import socket
import json
import secrets
import hashlib
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

host = "127.0.0.1"
port = 8080

client.connect((host, port))

print("Connected to server")
# message = "Hello Server"
# client.send(message.encode())
client_random = secrets.token_hex(8)
client_hello = {
    "type": "CLIENT_HELLO",
    "tls_version": "1.3",
    "cipher_suites": [
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256"
    ],
    "client_random": client_random
}
hello_json = json.dumps(client_hello)
print(hello_json)
client.send(hello_json.encode())
reply = client.recv(1024)
decoded_reply = reply.decode()
print(decoded_reply)

server_hello = json.loads(decoded_reply)

print(server_hello["type"])
print(server_hello["chosen_tls"])
print(server_hello["chosen_cipher"])
print(server_hello["server_random"])

certificate_reply = client.recv(20000)
decoded_certificate = certificate_reply.decode()

print(decoded_certificate)

certificate = json.loads(decoded_certificate)
signature_hex = certificate["signature"]
signature_bytes = bytes.fromhex(signature_hex)
ca_public_key = serialization.load_pem_public_key(
    certificate["ca_public_key"].encode()
)
del certificate["signature"]
certificate_data = json.dumps(certificate).encode()
print(certificate["type"])
print(certificate["domain"])
print(certificate["issuer"])
print(certificate["public_key"])
ca_public_key.verify(
    signature_bytes,
    certificate_data,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)
print("CERTIFICATE VERIFIED")
client_ec_private_key = ec.generate_private_key(
    ec.SECP256R1()
)
client_ec_public_key = client_ec_private_key.public_key()
client_ec_public_key_pem = client_ec_public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

client_ec_public_key_pem = client_ec_public_key_pem.decode()
client_key_exchange = {
    "type": "CLIENT_KEY_EXCHANGE",
    "client_ec_public_key": client_ec_public_key_pem
}
client_key_exchange_json = json.dumps(client_key_exchange)
client.send(client_key_exchange_json.encode())
server_key_exchange_reply = client.recv(20000)
decoded_server_key_exchange = server_key_exchange_reply.decode()
print(decoded_server_key_exchange)
server_key_exchange = json.loads(decoded_server_key_exchange)
server_ec_public_key_pem = server_key_exchange["server_ec_public_key"]
server_ec_public_key = serialization.load_pem_public_key(
    server_ec_public_key_pem.encode()
)
shared_secret = client_ec_private_key.exchange(
    ec.ECDH(),
    server_ec_public_key
)

print(shared_secret.hex())
session_key = hashlib.sha256(shared_secret).digest()

print(session_key.hex())

aesgcm = AESGCM(session_key)

nonce = secrets.token_bytes(12)

plaintext = b"Hello from secure client"

ciphertext = aesgcm.encrypt(nonce, plaintext, None)
encrypted_packet = {
    "nonce": nonce.hex(),
    "ciphertext": ciphertext.hex()
}
encrypted_packet_json = json.dumps(encrypted_packet)
client.send(encrypted_packet_json.encode())
