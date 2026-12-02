# Secure Client-Server Chat

## Project Overview

This project is a secure TCP chat application made of three Python programs:

- `server.py` — accepts client connections and relays encrypted messages.
- `client.py` — connects users to the server and sends or receives messages.
- `crypto_module.py` — contains the encryption, decryption, key, hashing, and signature functions.

The server acts as a relay. It knows which users are online and who is sending a message to whom, but it does not receive the plaintext message, a usable AES key, or a client's private RSA key.

## Requirements

- Python 3.10 or newer
- The `cryptography` Python package
- A TCP port that is available on the server computer

Install the required package with:

```bash
python -m pip install cryptography
```

On some systems, use `python3` instead of `python`.

## Files

Keep the three Python files in the same directory. The client imports `crypto_module.py`, so Python must be able to find that file in the same folder as the client.

If the downloaded files have names such as `client(1).py` and `server(1).py`, they may be renamed to `client.py` and `server.py` for simpler commands. The cryptographic module must remain named `crypto_module.py` unless the import statement in the client is changed.

## Starting the Server

Open a terminal in the project directory and run:

```bash
python server.py 5000
```

The number `5000` is the TCP port. You may use another available port, but clients must use the same port when connecting.

The server should display a message showing that it has started and is listening.

To stop the server, press:

```text
Ctrl+C
```

The server includes a shutdown handler that closes the listening socket when interrupted.

## Starting a Client

Open another terminal in the same directory and run:

```bash
python client.py 127.0.0.1 5000
```

For a client on another computer, replace `127.0.0.1` with the server computer's IP address:

```bash
python client.py 192.168.1.25 5000
```

The client asks for a username using the original command format:

```text
JOIN Alice
```

Use a different username in each client, such as `Alice`, `Bob`, and `Carol`.

## Private-Key Passwords

The first time a username is used, the client creates two files:

```text
Alice_private.pem
Alice_public.pem
```

The private key is encrypted with the password entered by the user. The public key is not secret and is registered with the server.

The private key is never sent over the network. Do not commit private-key files or passwords to GitHub.

When the same user starts the client again, the client asks for the password needed to unlock the existing private key.

## Client Commands

### Send a direct message

```text
MESG Bob Hello Bob
```

The client looks up Bob's public key, encrypts the message for Bob, signs the encrypted message, and sends the encrypted package to the server.

### Broadcast a message

```text
BCST Hello everyone
```

The client creates a separate encrypted message for every online recipient. This is necessary because every recipient needs an AES key encrypted specifically for their own RSA public key.

### List online users

```text
LIST
```

The server returns the currently connected usernames and their public keys.

### Display the local message log

```text
LOG
```

The client displays messages recorded locally after successful sending or verification. The server does not keep a plaintext message log.

### Disconnect

```text
QUIT
```

## Cryptographic Process

For every message, the client performs the following steps:

1. Generates a new random 256-bit AES key.
2. Generates a new random 12-byte AES-GCM nonce.
3. Encrypts the plaintext with AES-256-GCM.
4. Encrypts the AES key with the recipient's RSA public key using RSA-OAEP.
5. Builds the message fields.
6. Creates a SHA-256 hash of the sender, recipient, message number, timestamp, encrypted key, nonce, and ciphertext.
7. Signs that hash with the sender's RSA private key using RSA-PSS.
8. Converts binary values to Base64 so they can be sent inside JSON.

The signature covers these fields in this exact order:

```text
sender | recipient | message_number | timestamp | encrypted_key | nonce | ciphertext
```

When a message arrives, the receiver:

1. Checks that the message number has not already been accepted.
2. Checks that the message is addressed to the current client.
3. Recreates the SHA-256 hash.
4. Verifies the sender's signature.
5. Uses the receiver's private RSA key to recover the AES key.
6. Decrypts the ciphertext with AES-GCM.
7. Displays the plaintext only if all checks succeed.

## Network Message Format

The client and server exchange newline-delimited JSON messages. The newline marks the end of one network message because TCP does not preserve message boundaries.

A chat envelope contains fields similar to:

```json
{
  "type": "chat",
  "sender": "Alice",
  "recipient": "Bob",
  "message_number": 1,
  "timestamp": "2026-12-01T20:00:00+00:00",
  "encrypted_key": "Base64 text",
  "nonce": "Base64 text",
  "ciphertext": "Base64 text",
  "signature": "Base64 text"
}
```

Base64 is only an encoding format. It does not provide security by itself. The security comes from AES-GCM, RSA-OAEP, SHA-256, and RSA-PSS.

## Security Test Modes

The server can be started in a mode that intentionally changes or replays a message. Use a fresh server process for each test.

### Change the ciphertext

```bash
python server.py 5000 --malicious flip
```

The server flips one bit in the ciphertext. The receiver should reject the message because the signature or AES-GCM authentication check fails.

### Change a signed header field

```bash
python server.py 5000 --malicious header
```

The server changes the message number. The receiver should reject the message because the message number is included in the signed data.

### Route a message to the wrong recipient

```bash
python server.py 5000 --malicious wrong-recipient
```

If Carol is online, the server routes the message to Carol and changes the recipient field. The receiving client should reject it because the recipient field or signature is invalid, and Carol cannot decrypt an AES key encrypted for Bob.

### Replay a valid message

```bash
python server.py 5000 --replay
```

The server forwards the first message twice. The receiver should accept the first copy and reject the second copy because its message number has already been seen.

## Demonstration Procedure

1. Start the normal server.
2. Start Alice, Bob, and optionally Carol in separate terminals.
3. Register each client with a different username.
4. Send `MESG Bob Hello Bob` from Alice.
5. Show Bob's `[VERIFIED]` output.
6. Show the server log. It should contain Base64 ciphertext, an encrypted key, a nonce, and a signature, but not the plaintext.
7. Restart the server using one of the malicious test modes.
8. Send another message and show the receiving client rejecting the modified or replayed message.

## Security Limitations

- The server can still see usernames, recipients, message timing, and message sizes.
- The server distributes public keys, so this demonstration assumes clients trust the server's public-key directory.
- The application does not provide forward secrecy because it uses long-term RSA keys to protect message AES keys.
- The TCP connection itself is not encrypted with TLS. Message confidentiality is provided by the end-to-end encryption layer.
