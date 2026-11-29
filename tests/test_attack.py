import requests
import base64
import json
from hashlib import sha3_512
import oqs
from ecdsa import SigningKey, NIST256p
from base64 import b85encode, b85decode

def test_dilithium_security():
    # Check server mode
    mode_response = requests.get("http://localhost:5000/mode")
    mode = mode_response.json()
    is_quantum_attack = mode.get('quantum_attack', False)
    is_pqc = mode.get('use_pqc', True)
    
    print("\nStarting Security Tests")
    print(f"Mode: {'PQC (Dilithium3)' if is_pqc else 'ECDSA'}")
    print(f"Quantum Attack Simulation: {'ACTIVE' if is_quantum_attack else 'INACTIVE'}\n")

    # Test 1: Invalid signature
    print("Test 1: Invalid Signature")
    keys_response = requests.get("http://localhost:5000/keys/generate")
    keys = keys_response.json()
    
    fake_tx = {
        "sender_pubkey": keys["public_key"],
        "recipient": "attacker",
        "amount": 1000,
        "signature": base64.b85encode(b"FAKE_SIGNATURE").decode()
    }
    
    response = requests.post("http://localhost:5000/transactions/new", json=fake_tx)
    
    if is_quantum_attack and not is_pqc:
        if response.status_code == 201:
            print("PASS: Quantum attack simulation working (accepted fake ECDSA signature)")
        else:
            print("FAIL: Quantum attack mode did NOT accept fake signature")
            return False
    else:
        if response.status_code != 201:
            print("PASS: Correctly rejected fake signature")
        else:
            print("FAIL: Accepted invalid signature")
            return False

    # Test 2: Shor's attack simulation (ECDSA only)
    if not is_pqc:
        print("\nTest 2: Shor's Attack Simulation")
        
        victim_sk = SigningKey.generate(curve=NIST256p)
        victim_pk = victim_sk.verifying_key.to_string()
        
        attacker_sk = SigningKey.generate(curve=NIST256p)
        attacker_pk = attacker_sk.verifying_key.to_string()
        
        tx_data = {
            "sender": b85encode(victim_pk).decode('utf-8'),
            "recipient": "attacker",
            "amount": 1000
        }
        message = json.dumps(tx_data, sort_keys=True, separators=(',', ':')).encode()
        message_hash = sha3_512(message).digest()
        
        forged_sig = attacker_sk.sign(message_hash)
        
        forged_tx = {
            "sender_pubkey": b85encode(victim_pk).decode('utf-8'),
            "recipient": "attacker",
            "amount": 1000,
            "signature": b85encode(forged_sig).decode()
        }
        
        response = requests.post("http://localhost:5000/transactions/new", json=forged_tx)
        
        if is_quantum_attack:
            if response.status_code == 201:
                print("PASS: Accepted forged signature (simulates successful Shor's attack)")
            else:
                print("FAIL: Rejected forged signature - quantum attack simulation failed")
                return False
        else:
            if response.status_code != 201:
                print("PASS: Correctly rejected forged signature in normal mode")
            else:
                print("FAIL: Accepted forged signature in non-quantum mode")
                return False

    # Test 3: Valid Dilithium3 signature
    print("\nTest 3: Valid Dilithium3 Signature")
    with oqs.Signature("Dilithium3") as signer:
        public_key = signer.generate_keypair()
        private_key = signer.export_secret_key()
        
        valid_tx_data = {
            "sender": b85encode(public_key).decode('utf-8'),
            "recipient": "recipient",
            "amount": 1
        }
        valid_message = json.dumps(valid_tx_data, sort_keys=True, separators=(',', ':')).encode()
        valid_hash = sha3_512(valid_message).digest()
        
        valid_sig = signer.sign(valid_hash)
        
        valid_tx = {
            "sender_pubkey": b85encode(public_key).decode('utf-8'),
            "recipient": "recipient",
            "amount": 1,
            "signature": b85encode(valid_sig).decode()
        }
        
        response = requests.post("http://localhost:5000/transactions/new", json=valid_tx)
        if response.status_code == 201:
            print("PASS: Correctly accepted valid Dilithium3 signature")
        else:
            print("FAIL: Rejected valid Dilithium3 signature")
            return False

    # Test 4: Dilithium3 quantum attack resistance
    print("\nTest 4: Dilithium3 Quantum Attack Resistance")
    with oqs.Signature("Dilithium3") as signer:
        public_key = signer.generate_keypair()
        
        fake_tx = {
            "sender_pubkey": b85encode(public_key).decode('utf-8'),
            "recipient": "attacker",
            "amount": 1000,
            "signature": b85encode(b"x" * 3293).decode()
        }
        
        response = requests.post("http://localhost:5000/transactions/new", json=fake_tx)
        if response.status_code != 201:
            print("PASS: Dilithium3 rejected quantum attack simulation")
        else:
            print("FAIL: Dilithium3 accepted forged signature")
            return False

    # Test 5: Dilithium3 signature sensitivity
    print("\nTest 5: Dilithium3 Signature Sensitivity")
    with oqs.Signature("Dilithium3") as signer:
        public_key = signer.generate_keypair()
        private_key = signer.export_secret_key()
        
        tx_data = {
            "sender": b85encode(public_key).decode('utf-8'),
            "recipient": "recipient",
            "amount": 1
        }
        message = json.dumps(tx_data, sort_keys=True, separators=(',', ':')).encode()
        message_hash = sha3_512(message).digest()
        
        valid_sig = signer.sign(message_hash)
        
        tampered_sig = bytearray(valid_sig)
        tampered_sig[0] ^= 0x01  # Flip first bit
        
        tampered_tx = {
            "sender_pubkey": b85encode(public_key).decode('utf-8'),
            "recipient": "recipient",
            "amount": 1,
            "signature": b85encode(tampered_sig).decode()
        }
        
        response = requests.post("http://localhost:5000/transactions/new", json=tampered_tx)
        if response.status_code != 201:
            print("PASS: Dilithium3 rejected tampered signature")
        else:
            print("FAIL: Dilithium3 accepted tampered signature")
            return False

    return True

if __name__ == "__main__":
    print("\nQuantum-Resistant Blockchain Security Tests")
    print("Testing ECDSA vulnerabilities vs Dilithium3 resistance\n")
    
    if test_dilithium_security():
        print("\nALL TESTS PASSED")
    else:
        print("\nTESTS FAILED")
        exit(1)
