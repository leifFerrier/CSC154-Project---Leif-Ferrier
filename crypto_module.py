# Leif Ferrier
# CSC154 Project
# Crptographic helper module that provides functions for users to perform security checks and computations.
# Functions get imported into user processes.

#Import statements
import base64
import hashlib
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


#RSA settings used to encrypt AES keys and create signatures
OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)

PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH
)


#Converts binary data into text for JSON
def to_base64(data):
    return base64.b64encode(data).decode("ascii")


#Converts Base64 text back into binary data
def from_base64(data):
    return base64.b64decode(data.encode("ascii"), validate=True)


#Creates the exact fields that are included in the signature
def signed_text(message):
    fields = [
        message["sender"],
        message["recipient"],
        str(message["message_number"]),
        message["timestamp"],
        message["encrypted_key"],
        message["nonce"],
        message["ciphertext"]
    ]
    return "|".join(fields).encode("utf-8")


#Encrypts a message with AES and signs it with the sender's private key
def encrypt_and_sign(
    text,
    sender_name,
    receiver_name,
    message_number,
    timestamp,
    sender_private_key,
    receiver_public_key
):
    #Create a new AES-256 key and 12-byte nonce for every message
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    #Encrypt the plaintext message with AES-GCM
    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        text.encode("utf-8"),
        None
    )

    #Encrypt the AES key with the receiver's RSA public key
    encrypted_key = receiver_public_key.encrypt(aes_key, OAEP)

    #Create the message object without the signature first
    message = {
        "sender": sender_name,
        "recipient": receiver_name,
        "message_number": message_number,
        "timestamp": timestamp,
        "encrypted_key": to_base64(encrypted_key),
        "nonce": to_base64(nonce),
        "ciphertext": to_base64(ciphertext)
    }

    #Hash the required fields with SHA-256
    digest = hashlib.sha256(signed_text(message)).digest()

    #Sign the hash with the sender's private key
    signature = sender_private_key.sign(
        digest,
        PSS,
        utils.Prehashed(hashes.SHA256())
    )

    #Base64 allows the signature to be sent inside JSON
    message["signature"] = to_base64(signature)
    return message


#Verifies and decrypts a received message
def decrypt_and_verify(
    message,
    receiver_private_key,
    sender_public_key,
    expected_receiver
):
    #Make sure all security fields are present
    required_fields = {
        "sender", "recipient", "message_number", "timestamp",
        "encrypted_key", "nonce", "ciphertext", "signature"
    }

    if not required_fields.issubset(message):
        raise ValueError("message is missing security fields")

    #Make sure the message was intended for this client
    if message["recipient"] != expected_receiver:
        raise ValueError("message has the wrong recipient")

    #Recreate the SHA-256 hash used by the sender
    digest = hashlib.sha256(signed_text(message)).digest()
    try: #Verify the signature before decrypting or displaying anything
        sender_public_key.verify(
            from_base64(message["signature"]),
            digest,
            PSS,
            utils.Prehashed(hashes.SHA256())
        )
    except InvalidSignature as error:
        raise ValueError("signature verification failed") from error
    try: #Recover the AES key with the receiver's private RSA key
        aes_key = receiver_private_key.decrypt(
            from_base64(message["encrypted_key"]),
            OAEP
        )

        #Decrypt the message; GCM also checks for ciphertext changes
        plaintext = AESGCM(aes_key).decrypt(
            from_base64(message["nonce"]),
            from_base64(message["ciphertext"]),
            None
        )

        return plaintext.decode("utf-8")

    except (ValueError, InvalidTag, UnicodeDecodeError) as error:
        raise ValueError("message decryption failed") from error


#Creates a new RSA-2048 key pair
def generate_key_pair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    return private_key, private_key.public_key()


#Saves a private key in password-protected PEM format
def save_private_key(filename, private_key, password):
    with open(filename, "wb") as file:
        file.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(
                password.encode("utf-8")
            )
        ))

    try:
        os.chmod(filename, 0o600) #Sets the file permissions
    except OSError:
        pass


#Loads a password-protected private key
def load_private_key(filename, password):
    with open(filename, "rb") as file:
        private_key = serialization.load_pem_private_key(
            file.read(),
            password=password.encode("utf-8")
        )

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("private file does not contain an RSA key")

    if private_key.key_size < 2048:
        raise ValueError("RSA key must be at least 2048 bits")

    return private_key


#Converts a public key into PEM text
def public_key_to_pem(public_key):
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


#Loads a public key from PEM text
def pem_to_public_key(pem_text):
    public_key = serialization.load_pem_public_key(
        pem_text.encode("ascii")
    )

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("public file does not contain an RSA key")

    if public_key.key_size < 2048:
        raise ValueError("RSA key must be at least 2048 bits")

    return public_key
