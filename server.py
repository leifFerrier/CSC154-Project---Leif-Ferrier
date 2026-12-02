# Leif Ferrier
# CSC154 Project
# Secure chat server that handles client connections and routes data from one client to another. Server does not see plain text
# messages or keys.

#Import Statements
import argparse
import base64
import json
import socket
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

#Global Variables
MAX_FRAME = 256 * 1024
clients = []
users = []
lock = threading.RLock() #Thread lock


#Log Entry Data Class
@dataclass
class Entry:
    data: str
    date: str
    author: str
    receiver: str

#Client data class
@dataclass
class Client:
    key: socket.socket
    value: str
    public_key: str
    log: list[Entry] = field(default_factory=list)

#Message send function, sends JSON payload
def send_json(sock, obj):
    sock.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))

#Function takes incoming messages and decodes/parses the data
def incoming_objects(sock):
    buffer = b""
    while True:
        data = sock.recv(4096) #Receives from the socket
        if not data:
            return
        buffer += data
        if len(buffer) > MAX_FRAME:
            raise ValueError("message is too large")
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            if line:
                yield json.loads(line.decode("utf-8"))

#Function checks and returns online users
def current_online():
    with lock: #Uses lock so users table is not altered as it's being read
        return {
            "type": "online",
            "users": [user.value for user in users],
            "public_keys": {user.value: user.public_key for user in users},
        }

#Function searches the users dictionary for a specific user
def find_user(username):
    with lock: #Uses lock so that users disctionary is not altered as its being read from
        return next((user for user in users if user.value == username), None)

#Function for malicious mode tests, if malicious is not turend on the message passes through unaltered
def malicious_copy(message, mode):
    altered = dict(message)
    if mode == "flip": #Flips one single bit within the ciphertext
        ciphertext = bytearray(base64.b64decode(altered["ciphertext"]))
        ciphertext[0] ^= 1
        altered["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
    elif mode == "header": #Alters the message header
        altered["message_number"] = int(altered["message_number"]) + 1000
    elif mode == "wrong-recipient": #Redirects a message to the wrong recipient
        altered["recipient"] = "Carol" if altered["recipient"] != "Carol" else "Bob"
    return altered

#Relays the message to the recipient client
def relay_chat(message, args):
    recipient = str(message.get("recipient", ""))
    destination = find_user(recipient) #Finds recipient in user table
    # In this demonstration mode, a Bob-bound message is delivered to Carol.
    if args.malicious == "wrong-recipient": #If wrong recipient is turned on, change recipient
        destination = find_user("Carol") or destination
    if destination is None: #If user isn't found
        return False

    # These values are intentionally opaque to the relay. This log contains no plaintext
    print(
        f"[{datetime.now(timezone.utc).isoformat()}] RELAY "
        f"from={message.get('sender')} to={message.get('recipient')} "
        f"number={message.get('message_number')} nonce={message.get('nonce')} "
        f"encrypted_key={message.get('encrypted_key')} "
        f"ciphertext={message.get('ciphertext')} signature={message.get('signature')}",
        flush=True,
    )
    outgoing = malicious_copy(message, args.malicious) #Passes the message to check if testes need to be performed
    send_json(destination.key, outgoing) #Message gets sent
    if args.replay: #If replay is turned on, resend the same message after sending the first
        send_json(destination.key, outgoing)
        args.replay = False
    return True

#Server thread that handles incoming messages for each connection
def threaded(cliSock, addr, args):
    name = ""
    joined = False
    try:
        for message in incoming_objects(cliSock):
            kind = message.get("type") #Gets the message type
            if kind == "register" and not joined: #Register a new user, and perform checks
                name = str(message.get("username", "")).strip()
                public_key = message.get("public_key")
                if not name or not isinstance(public_key, str): #Invalid registration
                    send_json(cliSock, {"type": "error", "message": "invalid registration"})
                    return
                with lock:
                    if len(users) >= 10: #Chatroom is already full
                        send_json(cliSock, {"type": "error", "message": "server is full"})
                        return
                    if find_user(name) is not None: #If someone is already using the same username
                        send_json(cliSock, {"type": "error", "message": "username already in use"})
                        return
                    users.append(Client(cliSock, name, public_key)) #Checks passed, register message passed and user added
                    joined = True
                send_json(cliSock, {"type": "registered",
                                    "users": [user.value for user in users]})
                with lock:
                    peers = [user.key for user in users] 
                for peer in peers: #Traverses all current users
                    try:
                        send_json(peer, current_online()) #Sends all users an updated list of connections when a new one is established
                    except OSError:
                        pass
                print(f"{name} has joined the chatroom!") #Logs a new user join

            elif kind == "key_request" and joined: #Key Request from a user
                requested = find_user(str(message.get("username", ""))) #Finds the given user
                if requested is None: #If user can't be located
                    send_json(cliSock, {"type": "error", "request": "key",
                                        "username": message.get("username"),
                                        "message": "user not found"})
                else: #If user is located, send the key response with user public key
                    send_json(cliSock, {"type": "key_response",
                                        "username": requested.value,
                                        "public_key": requested.public_key})

            elif kind == "chat" and joined: #If a chat from one user to another is sent
                if message.get("sender") != name: #If username doesn't match sender name
                    send_json(cliSock, {"type": "error", "message": "sender mismatch"})
                    continue
                if not relay_chat(message, args): #If relay_chat() returns false, recipient wasn't found
                    send_json(cliSock, {"type": "error", "message": "user not found"})

            elif kind == "list" and joined: #If user requests a list
                send_json(cliSock, current_online()) #Online users are sent

            elif kind == "quit": #User wabts to quit
                break #Thread breaks the loop
            else:
                send_json(cliSock, {"type": "error", "message": "command not recognized"}) #For an unrecognized command
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Client ({addr}) disconnected: {exc}") #Connection was terminated 
    finally:
        with lock:
            users[:] = [user for user in users if user.key is not cliSock]
        if joined: #Before terminating the thread, inform all other users that the user has disconnected
            print(f"{name} has left the chatroom")
            with lock:
                peers = [user.key for user in users]
            for peer in peers:
                try:
                    send_json(peer, current_online())
                except OSError:
                    pass
        cliSock.close() #Close the server socket

#Creates the chatroom server, main thread lives here accepting connections
def createServer(port, args):
    serverSock = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #Creates the socket
    serverSock.bind(("0.0.0.0", port)) #Binds it to the provided port
    serverSock.listen(10) #Begins listening for connections
    print(f"The Chat Server Started (malicious={args.malicious or 'off'}, replay={args.replay})") #Success message
    try:
        while True: #Connection loop
            conn, addr = serverSock.accept() #Accepts a connection
            print(f"Connected with ({addr})") #Prints success statement
            myThread = threading.Thread(target=threaded, args=(conn, addr, args), daemon=True) #Creates a new thread 
            myThread.start() #Starts the thread
            clients.append(myThread) #Adds the new thread to a list

    except KeyboardInterrupt: #If a server gets shut down by interrrupt from keyboard
            print("Server Shutting Down...")

    finally:
            serverSock.close() #Close the socket
            print("Server Closed: Bye Bye :)") #Print message

#Main function, takes passed arguments and calls create server
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int) #Gets port number
    parser.add_argument("--malicious", choices=["flip", "header", "wrong-recipient"]) #Checks malicious
    parser.add_argument("--replay", action="store_true") #Checks replay
    args = parser.parse_args()
    createServer(args.port, args)


if __name__ == "__main__":
    main()
