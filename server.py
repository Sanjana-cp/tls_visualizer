import socket
import json
import secrets
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
# ca key pairs
ca_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
ca_public_key = ca_private_key.public_key()
# server key pairs
server_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
server_public_key = server_private_key.public_key()

host = "127.0.0.1"
port = 8080

server.bind((host, port))
server.listen()

print(f"Server listening on {host}:{port}")
connection, address = server.accept()
print(f"Connected to client: {address}")
message = connection.recv(1024)
decoded_message = message.decode()
print(decoded_message)
client_hello = json.loads(decoded_message)
print(client_hello["type"])
print(client_hello["tls_version"])
print(client_hello["cipher_suites"])
print(client_hello["client_random"])
server_random = secrets.token_hex(8)
chosen_tls = client_hello["tls_version"]
chosen_cipher = client_hello["cipher_suites"][0]
server_hello = {
    "type": "SERVER_HELLO",
    "chosen_tls": chosen_tls,
    "chosen_cipher": chosen_cipher,
    "server_random": server_random
}
print(server_hello)
server_hello_json = json.dumps(server_hello)
connection.send(server_hello_json.encode())

server_public_key_pem = server_public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
server_public_key_pem = server_public_key_pem.decode()
ca_public_key_pem = ca_public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
ca_public_key_pem = ca_public_key_pem.decode()
certificate = {
    "type": "CERTIFICATE",
    "domain": "tlsvisualizer.com",
    "issuer": "Demo CA",
    "public_key": server_public_key_pem,
    "ca_public_key": ca_public_key_pem
}
certificate_data = json.dumps(certificate).encode()
signature = ca_private_key.sign(
    certificate_data,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)
signature_hex = signature.hex()
certificate["signature"] = signature_hex
print(certificate)
certificate_json = json.dumps(certificate)
connection.send(certificate_json.encode())
server_ec_private_key = ec.generate_private_key(
    ec.SECP256R1()
)
server_ec_public_key = server_ec_private_key.public_key()

client_key_exchange_reply = connection.recv(20000)
decoded_client_key_exchange = client_key_exchange_reply.decode()
print(decoded_client_key_exchange)
client_key_exchange = json.loads(decoded_client_key_exchange)
client_ec_public_key_pem = client_key_exchange["client_ec_public_key"]
client_ec_public_key = serialization.load_pem_public_key(
    client_ec_public_key_pem.encode()
)

shared_secret = server_ec_private_key.exchange(
    ec.ECDH(),
    client_ec_public_key
)

print(shared_secret.hex())
session_key = hashlib.sha256(shared_secret).digest()

print(session_key.hex())
server_ec_public_key_pem = server_ec_public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
server_ec_public_key_pem = server_ec_public_key_pem.decode()
server_key_exchange = {
    "type": "SERVER_KEY_EXCHANGE",
    "server_ec_public_key": server_ec_public_key_pem
}
server_key_exchange_json = json.dumps(server_key_exchange)
connection.send(server_key_exchange_json.encode())
encrypted_packet_reply = connection.recv(20000)
decoded_encrypted_packet = encrypted_packet_reply.decode()

print(decoded_encrypted_packet)
encrypted_packet = json.loads(decoded_encrypted_packet)
nonce = bytes.fromhex(encrypted_packet["nonce"])
ciphertext = bytes.fromhex(encrypted_packet["ciphertext"])
aesgcm = AESGCM(session_key)

plaintext = aesgcm.decrypt(nonce, ciphertext, None)
print(plaintext.decode())
# print(message.decode())
# reply = "Hello Client"
# connection.send(reply.encode())