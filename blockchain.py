import hashlib
import json
import time
from urllib.parse import urlparse
from uuid import uuid4
from base64 import b85encode, b85decode
from hashlib import sha3_512  # Updated to sha3-512
import oqs
import requests
from flask import Flask, jsonify, request
from ecdsa import SigningKey, VerifyingKey, NIST256p, BadSignatureError
import statistics
from functools import wraps
from argparse import ArgumentParser

def get_precise_time():
    try:
        return time.perf_counter_ns()
    except AttributeError:
        return int(time.perf_counter() * 1e9)

class Benchmark:
    def __init__(self):
        self.measurements = {
            'block_operations': {
                'creation': [],
                'mining': [],
                'validation': []
            },
            'transaction_operations': {
                'validation': {
                    'dilithium': [],
                    'ecdsa': [],
                    'invalid': [],
                    'coinbase': []
                },
                'processing': []
            },
            'crypto_operations': {
                'dilithium': {
                    'keygen': [],
                    'sign': [],
                    'verify': []
                },
                'ecdsa': {
                    'keygen': [],
                    'sign': [],
                    'verify': []
                }
            },
            'network_operations': {
                'consensus': [],
                'node_registration': []
            }
        }
    
    def record(self, category, operation, value, subcategory=None):
        try:
            if subcategory:
                if category not in self.measurements:
                    self.measurements[category] = {}
                if operation not in self.measurements[category]:
                    self.measurements[category][operation] = {}
                if subcategory not in self.measurements[category][operation]:
                    self.measurements[category][operation][subcategory] = []
                self.measurements[category][operation][subcategory].append(value)
            else:
                if category not in self.measurements:
                    self.measurements[category] = {}
                if operation not in self.measurements[category]:
                    self.measurements[category][operation] = []
                self.measurements[category][operation].append(value)
        except Exception as e:
            print(f"Benchmark recording error: {str(e)}")

    def get_stats(self):
        stats = {}
        for category, operations in self.measurements.items():
            stats[category] = {}
            for operation, data in operations.items():
                if isinstance(data, dict):
                    stats[category][operation] = {}
                    for subcat, values in data.items():
                        stats[category][operation][subcat] = self._calculate_stats(values)
                else:
                    stats[category][operation] = self._calculate_stats(data)
        return stats
    
    def _calculate_stats(self, values):
        if not values:
            return None
        return {
            'mean': statistics.mean(values),
            'stdev': statistics.stdev(values) if len(values) > 1 else 0,
            'min': min(values),
            'max': max(values),
            'count': len(values),
            'unit': 'ms'
        }

class Blockchain:
    def __init__(self, use_pqc=True, simulate_quantum=False):
        self.current_transactions = []
        self.chain = []
        self.nodes = set()
        self.use_pqc = use_pqc
        self.simulate_quantum = simulate_quantum
        self.pqc_alg = "Dilithium3"  # Only Dilithium3 now
        self.difficulty = 4
        self.target_block_time = 10
        self.benchmark = Benchmark()
        
        if self.simulate_quantum and not self.use_pqc:
            print("\n⚠️ QUANTUM ATTACK SIMULATION ACTIVE ⚠️")
            print("All ECDSA signatures will be accepted (Shor's algorithm simulation)\n")
            
        self.new_block(previous_hash='1', proof=100)

    def register_node(self, address):
        start_time = get_precise_time()
        parsed_url = urlparse(address)
        if parsed_url.netloc:
            self.nodes.add(parsed_url.netloc)
        elif parsed_url.path:
            self.nodes.add(parsed_url.path)
        else:
            raise ValueError('Invalid URL')
        self.benchmark.record('network_operations', 'node_registration', 
                            (get_precise_time() - start_time) / 1e6)

    def valid_chain(self, chain):
        start_time = get_precise_time()
        last_block = chain[0]
        current_index = 1

        while current_index < len(chain):
            block = chain[current_index]
            if block['previous_hash'] != self.hash(last_block):
                self.benchmark.record('block_operations', 'validation', 
                                    (get_precise_time() - start_time) / 1e6)
                return False

            for tx in block['transactions']:
                if not self.validate_transaction(tx):
                    self.benchmark.record('block_operations', 'validation', 
                                        (get_precise_time() - start_time) / 1e6)
                    return False

            if not self.valid_proof(last_block['proof'], block['proof'], self.hash(last_block), self.difficulty):
                self.benchmark.record('block_operations', 'validation', 
                                    (get_precise_time() - start_time) / 1e6)
                return False

            last_block = block
            current_index += 1
        
        self.benchmark.record('block_operations', 'validation', 
                            (get_precise_time() - start_time) / 1e6)
        return True

    def resolve_conflicts(self):
        start_time = get_precise_time()
        neighbours = self.nodes
        new_chain = None
        max_length = len(self.chain)

        for node in neighbours:
            response = requests.get(f'http://{node}/chain')
            if response.status_code == 200:
                length = response.json()['length']
                chain = response.json()['chain']
                if length > max_length and self.valid_chain(chain):
                    max_length = length
                    new_chain = chain

        result = False
        if new_chain:
            self.chain = new_chain
            result = True
        
        self.benchmark.record('network_operations', 'consensus', 
                            (get_precise_time() - start_time) / 1e6)
        return result

    def new_block(self, proof, previous_hash):
        start_time = get_precise_time()
        block = {
            'index': len(self.chain) + 1,
            'timestamp': time.time(),
            'transactions': self.current_transactions,
            'proof': proof,
            'previous_hash': previous_hash or self.hash(self.chain[-1]),
        }
        self.current_transactions = []
        self.chain.append(block)
        self.adjust_difficulty()
        self.benchmark.record('block_operations', 'creation', 
                            (get_precise_time() - start_time) / 1e6)
        return block

    def adjust_difficulty(self):
        if len(self.chain) <= 1:
            return

        last_block = self.chain[-1]
        previous_block = self.chain[-2]
        time_taken = last_block['timestamp'] - previous_block['timestamp']

        print(f"Time taken to mine last block: {time_taken:.2f} seconds")
        print(f"Target block time: {self.target_block_time} seconds")
        print(f"Current difficulty: {self.difficulty}")

        if time_taken < self.target_block_time:
            self.difficulty += 1
            print(f"Difficulty increased to {self.difficulty}")
        else:
            new_difficulty = max(1, self.difficulty - 1)
            if new_difficulty < self.difficulty:
                self.difficulty = new_difficulty
                print(f"Difficulty decreased to {self.difficulty}")
            else:
                print(f"Difficulty remains the same: {self.difficulty}")

    def new_transaction(self, sender_pubkey, recipient, amount, signature, is_coinbase=False):
        start_time = get_precise_time()
        transaction = {
            'sender': b85encode(sender_pubkey).decode('utf-8'),
            'recipient': recipient,
            'amount': amount,
            'signature': b85encode(signature).decode('utf-8'),
            'is_coinbase': is_coinbase
        }
        self.current_transactions.append(transaction)
        self.benchmark.record('transaction_operations', 'processing', 
                            (get_precise_time() - start_time) / 1e6)
        return self.last_block['index'] + 1

    def validate_transaction(self, transaction):
        start_time = get_precise_time()
        
        if transaction.get('is_coinbase', False):
            self.benchmark.record('transaction_operations', 'validation', 
                                (get_precise_time() - start_time) / 1e6, 'coinbase')
            return True

        try:
            message = json.dumps({
                'sender': transaction['sender'],
                'recipient': transaction['recipient'],
                'amount': transaction['amount']
            }, sort_keys=True, separators=(',', ':')).encode()
            
            message_hash = sha3_512(message).digest()  # Updated to sha3-512

            if self.simulate_quantum and not self.use_pqc:
                print("[Shor's Simulation] Accepting broken ECDSA sig")
                self.benchmark.record('transaction_operations', 'validation', 
                                    (get_precise_time() - start_time) / 1e6, 'ecdsa')
                return True

            if self.use_pqc:
                sig = b85decode(transaction['signature'])
                expected_length = 3293  # Fixed for Dilithium3
                if len(sig) != expected_length:
                    print(f"Invalid signature length: {len(sig)} bytes (expected {expected_length})")
                    self.benchmark.record('transaction_operations', 'validation', 
                                        (get_precise_time() - start_time) / 1e6, 'invalid')
                    return False
                    
                verify_start = get_precise_time()
                with oqs.Signature(self.pqc_alg) as verifier:
                    public_key = b85decode(transaction['sender'])
                    result = verifier.verify(message_hash, sig, public_key)
                verify_time = (get_precise_time() - verify_start) / 1e6
                self.benchmark.record('crypto_operations', 'dilithium', verify_time, 'verify')
            else:
                verify_start = get_precise_time()
                vk = VerifyingKey.from_string(
                    b85decode(transaction['sender']),
                    curve=NIST256p
                )
                result = vk.verify(
                    b85decode(transaction['signature']),
                    message_hash
                )
                verify_time = (get_precise_time() - verify_start) / 1e6
                self.benchmark.record('crypto_operations', 'ecdsa', verify_time, 'verify')

            total_time = (get_precise_time() - start_time) / 1e6
            category = 'dilithium' if self.use_pqc else 'ecdsa'
            if not result:
                category = 'invalid'
            self.benchmark.record('transaction_operations', 'validation', total_time, category)
            
            return result
            
        except Exception as e:
            self.benchmark.record('transaction_operations', 'validation', 
                                (get_precise_time() - start_time) / 1e6, 'invalid')
            print(f"Validation error: {type(e).__name__}: {str(e)}")
            return False

    @property
    def last_block(self):
        return self.chain[-1]

    @staticmethod
    def hash(block):
        block_string = json.dumps(block, sort_keys=True).encode()
        return sha3_512(block_string).hexdigest()  # Updated to sha3-512

    def proof_of_work(self, last_block):
        start_time = get_precise_time()
        last_proof = last_block['proof']
        last_hash = self.hash(last_block)
        proof = 0
        while not self.valid_proof(last_proof, proof, last_hash, self.difficulty):
            proof += 1
        self.benchmark.record('block_operations', 'mining', 
                            (get_precise_time() - start_time) / 1e6)
        return proof

    @staticmethod
    def valid_proof(last_proof, proof, last_hash, difficulty):
        guess = f'{last_proof}{proof}{last_hash}'.encode()
        guess_hash = sha3_512(guess).hexdigest()  # Updated to sha3-512
        return guess_hash[:difficulty] == "0" * difficulty

app = Flask(__name__)
node_identifier = str(uuid4()).replace('-', '')

@app.route('/mode', methods=['GET'])
def get_mode():
    return jsonify({
        'use_pqc': blockchain.use_pqc,
        'quantum_attack': blockchain.simulate_quantum,
        'algorithm': blockchain.pqc_alg if blockchain.use_pqc else 'ECDSA',
        'security_status': 'quantum-resistant' if blockchain.use_pqc else 
                         ('vulnerable (quantum simulation)' if blockchain.simulate_quantum else 'classical'),
        'difficulty': blockchain.difficulty,
        'target_block_time': blockchain.target_block_time
    }), 200

@app.route('/mine', methods=['GET'])
def mine():
    if len(blockchain.chain) < 3:
        for _ in range(3):
            dummy_proof = blockchain.proof_of_work(blockchain.last_block)

    last_block = blockchain.last_block
    proof = blockchain.proof_of_work(last_block)

    keygen_start = get_precise_time()
    try:
        if blockchain.use_pqc:
            with oqs.Signature(blockchain.pqc_alg) as signer:
                public_key = signer.generate_keypair()
                private_key = signer.export_secret_key()
        else:
            sk = SigningKey.generate(curve=NIST256p)
            public_key = sk.verifying_key.to_string()
            private_key = sk.to_string()
    except Exception as e:
        print(f"Error generating keys: {str(e)}")
        return jsonify({'error': 'Failed to generate keys'}), 500
        
    keygen_time = (get_precise_time() - keygen_start) / 1e6
    
    category = 'dilithium' if blockchain.use_pqc else 'ecdsa'
    blockchain.benchmark.record('crypto_operations', category, keygen_time, 'keygen')

    blockchain.new_transaction(
        sender_pubkey=b'',
        recipient=b85encode(public_key).decode('utf-8'),
        amount=1,
        signature=b'',
        is_coinbase=True
    )

    previous_hash = blockchain.hash(last_block)
    block = blockchain.new_block(proof, previous_hash)

    response = {
        'message': "New Block Forged",
        'index': block['index'],
        'transactions': block['transactions'],
        'proof': block['proof'],
        'previous_hash': block['previous_hash'],
        'difficulty': blockchain.difficulty,
        'keygen_time_ms': keygen_time
    }
    return jsonify(response), 200

@app.route('/transactions/new', methods=['POST'])
def new_transaction():
    values = request.get_json()
    required = ['sender_pubkey', 'recipient', 'amount', 'signature']
    if not all(k in values for k in required):
        return 'Missing values', 400

    try:
        temp_transaction = {
            'sender': b85encode(b85decode(values['sender_pubkey'])).decode(),
            'recipient': values['recipient'],
            'amount': values['amount'],
            'signature': values['signature'],
            'is_coinbase': False
        }
        
        if not blockchain.validate_transaction(temp_transaction):
            return jsonify({'error': 'Invalid transaction signature'}), 400

        index = blockchain.new_transaction(
            b85decode(values['sender_pubkey']),
            values['recipient'],
            values['amount'],
            b85decode(values['signature'])
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 400

    response = {'message': f'Transaction will be added to Block {index}'}
    return jsonify(response), 201

@app.route('/transactions/sign', methods=['POST'])
def sign_transaction():
    values = request.get_json()
    required = ['private_key', 'sender', 'recipient', 'amount']
    if not all(k in values for k in required):
        return 'Missing values', 400

    try:
        transaction_data = {
            'sender': values['sender'],
            'recipient': values['recipient'],
            'amount': values['amount']
        }
        message = json.dumps(transaction_data, sort_keys=True, separators=(',', ':')).encode()
        message_hash = sha3_512(message).digest()  # Updated to sha3-512
        
        if blockchain.use_pqc:
            with oqs.Signature(blockchain.pqc_alg) as signer:
                signer.import_secret_key(b85decode(values['private_key']))
                signature = signer.sign(message_hash)
        else:
            sk = SigningKey.from_string(
                b85decode(values['private_key']),
                curve=NIST256p
            )
            signature = sk.sign(message_hash)

        return jsonify({
            'signature': b85encode(signature).decode('utf-8'),
            'message_hash': b85encode(message_hash).decode('utf-8')
        }), 200

    except Exception as e:
        print(f"Signing error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/keys/generate', methods=['GET'])
def generate_keys():
    try:
        keygen_start = get_precise_time()
        if blockchain.use_pqc:
            with oqs.Signature(blockchain.pqc_alg) as signer:
                public_key = signer.generate_keypair()
                private_key = signer.export_secret_key()
        else:
            sk = SigningKey.generate(curve=NIST256p)
            private_key = sk.to_string()
            public_key = sk.verifying_key.to_string()
        keygen_time = (get_precise_time() - keygen_start) / 1e6
        
        category = 'dilithium' if blockchain.use_pqc else 'ecdsa'
        blockchain.benchmark.record('crypto_operations', category, keygen_time, 'keygen')

        return jsonify({
            'public_key': b85encode(public_key).decode('utf-8'),
            'private_key': b85encode(private_key).decode('utf-8'),
            'algorithm': blockchain.pqc_alg if blockchain.use_pqc else 'ECDSA',
            'keygen_time_ms': keygen_time
        }), 200
    except Exception as e:
        print(f"Error generating keys: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/chain', methods=['GET'])
def full_chain():
    response = {
        'chain': blockchain.chain,
        'length': len(blockchain.chain),
    }
    return jsonify(response), 200

@app.route('/nodes/register', methods=['POST'])
def register_nodes():
    values = request.get_json()
    nodes = values.get('nodes')
    if nodes is None:
        return "Error: Please supply a valid list of nodes", 400

    for node in nodes:
        blockchain.register_node(node)

    response = {
        'message': 'New nodes have been added',
        'total_nodes': list(blockchain.nodes),
    }
    return jsonify(response), 201

@app.route('/nodes/resolve', methods=['GET'])
def consensus():
    replaced = blockchain.resolve_conflicts()
    if replaced:
        response = {'message': 'Our chain was replaced', 'new_chain': blockchain.chain}
    else:
        response = {'message': 'Our chain is authoritative', 'chain': blockchain.chain}
    return jsonify(response), 200

@app.route('/benchmark', methods=['GET'])
def get_benchmarks():
    stats = blockchain.benchmark.get_stats()
    return jsonify({
        'performance_metrics': stats,
        'current_config': {
            'algorithm': blockchain.pqc_alg if blockchain.use_pqc else 'ECDSA',
            'quantum_simulation': blockchain.simulate_quantum,
            'difficulty': blockchain.difficulty,
            'block_time_target': blockchain.target_block_time,
            'chain_length': len(blockchain.chain),
            'pending_transactions': len(blockchain.current_transactions)
        }
    }), 200

if __name__ == '__main__':
    parser = ArgumentParser()
    parser.add_argument('-p', '--port', default=5000, type=int, help='port to listen on')
    parser.add_argument('--ecdsa', action='store_false', dest='use_pqc', 
                       help='use ECDSA instead of PQC (Dilithium3)')
    parser.add_argument('--quantum-attack', action='store_true',
                       help='simulate quantum attack on ECDSA (requires --ecdsa flag)')
    args = parser.parse_args()
    
    if args.quantum_attack and args.use_pqc:
        print("Error: Quantum attack simulation only works with ECDSA (use --ecdsa flag)")
        exit(1)
    
    blockchain = Blockchain(use_pqc=args.use_pqc, simulate_quantum=args.quantum_attack)
    
    app.run(host='0.0.0.0', port=args.port)