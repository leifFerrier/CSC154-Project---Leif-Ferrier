# Leif Ferrier
# CSC154 Project
# Client program that connects to the server, sends encrypted and secure messages, then accepts messages and
# confirms the authgenticity of the messages before they are printed.

#Import Statements
import argparse
import json
import os
import socket
import threading
from datetime import datetime, timezone
from getpass import getpass

#Imports the functions from the crypto module
from crypto_module import (
    decrypt_and_verify,
    encrypt_and_sign,
    generate_key_pair,
    load_private_key,
    pem_to_public_key,
    public_key_to_pem,
    save_private_key
)

#Global variables
running = True
mySock = None #Client-Server Socket
name = "" #Name of client
private_key = None #Private Key placeholder
public_keys = {} #Cache of user public keys
key_waiters = {} #Cache of threads waiting on a key
key_lock = threading.Lock() #Creates a lock for accessing public keys
send_lock = threading.Lock() #Creates a lock for sending messages
message_number = 1 #Initializes the sending number to 1
highest_received = {} #Keeps a cache of highest received messages numbers from each client
local_log = [] #Clients own kept log

#Function that sends JSON payloads over the socket
def send_json(sock, obj):
    with send_lock:
        sock.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))


#Function that either generates a new key pair and saves it using crypto module functions, or loads exisitng keys
def load_or_create_keys(username):
    global private_key

    #Loads the file paths
    private_path = f"{username}_private.pem" 
    public_path = f"{username}_public.pem"

    #Gets password for private key file
    password = getpass(f"Password for {private_path}: ")
    if os.path.exists(private_path): #If files exist, load the keys
        private_key = load_private_key(private_path, password)
    else: #If they don't exist, call the functions to generate and store the keys while generating the public_key file
        private_key, public_key = generate_key_pair()
        save_private_key(private_path, private_key, password)
        with open(public_path, "w", encoding="ascii") as key_file:
            key_file.write(public_key_to_pem(public_key))
    return private_key.public_key()

#Receiever thread function for the client, listens for incoming messages
def receive_messages(thisSock):
    global running
    buffer = b""
    while running:
        try:
            data = thisSock.recv(4096) #Receive a message from the socket
            if not data:
                break #Break if empty message
            buffer += data #Add data to a buffer
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1) #Seperate the correct JSON payload
                if not line:
                    continue
                message = json.loads(line.decode("utf-8")) #Load up the message
                kind = message.get("type") #Get the message type

                #If message is a chat, send it off to get processed
                if kind == "chat":
                    receive_chat(message) 

                    #If message is key response
                elif kind == "key_response":
                    try: 
                        key = pem_to_public_key(message["public_key"]) #Loads the public key
                        with key_lock: #Locks to access cache of public keys
                            public_keys[message["username"]] = key #Sets a new value for the key
                            waiter = key_waiters.get(message["username"]) #Finds the waiter for the specific key
                        if waiter:
                            waiter.set() #Signals the waiter if they exist
                    except Exception as exc:
                        print(f"[KEY ERROR] {exc}")

                #If message is a list of online users
                elif kind == "online":
                    for user, pem in message.get("public_keys", {}).items(): #Get public keys and usernames
                        try:
                            with key_lock:
                                public_keys[user] = pem_to_public_key(pem) #Store public keys
                        except Exception:
                            pass
                    print("Online users: " + " , ".join(message.get("users", []))) #Print online users list

                #If message is a register confirmation, print a success message
                elif kind == "registered":
                    print("Joined securely.")

                #If an error message was received
                elif kind == "error":
                    print("Server error: " + str(message.get("message")))
                    if message.get("request") == "key": #If server couldn't find the reuested user key
                        with key_lock:
                            waiter = key_waiters.get(message.get("username")) #Find the waiter
                        if waiter:
                            waiter.set() #Release the waiter
        except (OSError, json.JSONDecodeError) as exc:
            if running:
                print(f"Disconnected from Server: {exc}")
            break
    running = False

#If the message recieved was a chat from another user, function will verify/reject the message
def receive_chat(message):
    sender = str(message.get("sender", "")) #Get the sender of the message
    try:
        number = int(message["message_number"])

        #Get message number and reject if it was already sent
        if number <= highest_received.get(sender, 0): 
            print(f"[REJECTED] replayed message number {number} from {sender}")
            return
        with key_lock:
            sender_key = public_keys.get(sender) #Get sender public key, reject if not available
        if sender_key is None:
            print(f"[REJECTED] no public key for {sender}")
            return
        text = decrypt_and_verify(message, private_key, sender_key, name)

        #Decrypt the message, reject if recipient name doesn't match
        if message.get("recipient") != name:
            print("[REJECTED] message was not addressed to this client")
            return

        #If message passed the verification
        highest_received[sender] = number #Update the message number for the sender
        local_log.append(f"{sender} -> {name}: {text}") #Add message to the local log
        print(f"[VERIFIED] {sender}: {text}") #Print verified message
    except Exception as exc:
        print(f"[REJECTED] message from {sender}: {exc}")

#Checks for public key, sends a request to the server if the client doesn't already have it
def get_public_key(username):
    with key_lock:
        key = public_keys.get(username)
        if key: #If client has the key, return it
            return key

        #If client doesn't have a key, create a wait event for the thread
        waiter = key_waiters.setdefault(username, threading.Event())
        waiter.clear()
    send_json(mySock, {"type": "key_request", "username": username}) #Sends a key request to the server
    if not waiter.wait(10): #Waits for a response, timesout if not met
        raise TimeoutError("timed out waiting for public key")
    with key_lock: #Stops waiting, goes to check if key was received
        key = public_keys.get(username)
    if key is None: #If didn't get a key, raise an error
        raise ValueError("recipient public key is unavailable")
    return key #Return key on success

#Sends a chat message after encryption and signing occur
def send_message(receiver, text):
    global message_number

    #Encrypt and sign usng module functions
    message = encrypt_and_sign(
        text,
        name,
        receiver,
        message_number,
        datetime.now(timezone.utc).isoformat(),
        private_key,
        get_public_key(receiver)
    )

    #Send encrypted/signed message
    send_json(mySock, {"type": "chat", **message})
    message_number += 1 #Update message number
    local_log.append(f"{name} -> {receiver}: {text}") #Update the local log

#Send a quit message to the server then closes the connection
def close_connect(thisSock):
    global running
    running = False
    try:
        send_json(thisSock, {"type": "quit"})
    except OSError:
        pass
    thisSock.close()

#Main function, connects/registers with server, creates listening thread, receives user input and controls sent messages
def main():
    global mySock, name
    parser = argparse.ArgumentParser()
    parser.add_argument("hostname") #Get host IP
    parser.add_argument("port", type=int) #Get input port
    args = parser.parse_args()
    thisIP = socket.gethostbyname(args.hostname) #Get the IP
    mySock = socket.create_connection((thisIP, args.port), timeout=10) #Create the socket connection
    mySock.settimeout(None)
    print(f"Connected to server [{thisIP} , {args.port}]") #Print a success message

    #Collect user input to set username
    response = input("Enter JOIN followed by your username: ")
    while not response.startswith("JOIN ") or not response[5:].strip():
        print("Error: response must start with JOIN followed by your username")
        response = input("Enter JOIN followed by your username: ")
    name = response[5:].strip()

    #Generates keys for the user and stores them
    public_key = load_or_create_keys(name)
    public_pem = public_key_to_pem(public_key)

    #Sends register message back to server
    send_json(mySock, {"type": "register", "username": name, "public_key": public_pem})

    #Creates a new thread and tasks it to receive messages
    threading.Thread(target=receive_messages, args=(mySock,), daemon=True).start()

    #User input section, prints command usage
    print("Commands: BCST message | MESG user message | LIST | LOG | QUIT")
    while running:
        try:
            response = input() #Takes the input
        except (EOFError, KeyboardInterrupt):
            break

        #If user wants to send a message
        if response.startswith("MESG "):
            parts = response.split(" ", 2)
            if len(parts) == 3:
                try:
                    send_message(parts[1], parts[2]) #Calls function to send message with recipient name and message
                except Exception as exc:
                    print(f"Could not send message: {exc}")
            else:
                print("Usage: MESG username message")

        #If user wants to send a broadcast to everyone
        elif response.startswith("BCST "):
            print("Broadcast is sent as separately encrypted messages to each online user.")

            #Sends a seperate encrypted message to everyone in the server
            with key_lock:
                recipients = [user for user in public_keys if user != name]
            for user in recipients:
                try:
                    send_message(user, response[5:])
                except Exception as exc:
                    print(f"Could not send to {user}: {exc}")

        #If the user wants a list of online users, sends a list request to server
        elif response == "LIST":
            send_json(mySock, {"type": "list"})

        #If the user wants to view the local message log
        elif response == "LOG":
            print("Local message log:")
            for entry in local_log: #Print every entry in the log
                print(entry)

        #If the user wants to quit the server, break out of the loop
        elif response == "QUIT":
            break
        else: #Default if a command is not recognized
            print("Command not recognized - use BCST, MESG, LIST, LOG, or QUIT")

    #Close the socket outside of the loop
    close_connect(mySock)


if __name__ == "__main__":
    main()
