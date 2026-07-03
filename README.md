# TLS Visualizer

A mini TLS 1.3 handshake simulator built using Python sockets and cryptography.

## Features
- Client Hello / Server Hello
- Certificate exchange
- CA signature verification
- ECDHE key exchange
- Shared secret generation
- Session key derivation
- AES-GCM encrypted communication

## Tech Stack
- Python
- Socket Programming
- Cryptography

## Installation

```bash
pip install -r requirements.txt
```

## Run

Start server:
```bash
python server.py
```

Start client:
```bash
python client.py
```