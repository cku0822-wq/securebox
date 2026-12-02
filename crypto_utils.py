import json
import base64
from Crypto import Random
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import scrypt
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Signature import PKCS1_v1_5
from Crypto.Hash import SHA512, SHA256, HMAC


# [AI 활용] 기존 로컬 파일 입출력(writeToFile/readFromFile) 방식 대신,
# 웹 위젯(st.text_area, st.code 등) 전달 시 TypeError를 방지하도록
# Base64 양방향 문자열 직렬화 방식을 AI가 추천하여 적용함.
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode('utf-8')


def b64d(data_str: str) -> bytes:
    return base64.b64decode(data_str.encode('utf-8'), validate=True)


def gcd(a: int, b: int) -> int:
    while b != 0:
        a, b = b, a % b
    return a


def find_generators(n: int) -> list:
    s = set(num for num in range(1, n) if gcd(num, n) == 1)
    results = []
    for a in s:
        g = set(pow(a, x, n) for x in range(1, n))
        if g == s:
            results.append(a)
    return results


def get_primes_in_range(x: int, y: int) -> list:
    primes = []
    for n in range(x, y):
        if n > 1 and all(n % i != 0 for i in range(2, int(n ** 0.5) + 1)):
            primes.append(n)
    return primes


def aes_gcm_encrypt(password: str, plaintext: str) -> dict:
    salt = get_random_bytes(16)
    key = scrypt(password.encode('utf-8'), salt, 32, N=2 ** 14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
    return {
        "ciphertext": b64e(ciphertext),
        "tag": b64e(tag),
        "nonce": b64e(cipher.nonce),
        "salt": b64e(salt)
    }


def aes_gcm_decrypt(password: str, bundle: dict) -> str:
    salt = b64d(bundle["salt"])
    key = scrypt(password.encode('utf-8'), salt, 32, N=2 ** 14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM, nonce=b64d(bundle["nonce"]))
    decrypted = cipher.decrypt_and_verify(b64d(bundle["ciphertext"]), b64d(bundle["tag"]))
    return decrypted.decode('utf-8')


def aes_ofb_sha512_encrypt(plaintext: str) -> dict:
    raw_msg = plaintext.encode('utf-8')
    hash_hex = SHA512.new(raw_msg).hexdigest()
    payload = (hash_hex + plaintext).encode('utf-8')

    key = get_random_bytes(32)
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_OFB, iv)
    ciphertext = cipher.encrypt(payload)
    return {
        "key": b64e(key),
        "iv": b64e(iv),
        "ciphertext": b64e(ciphertext)
    }


def aes_ofb_sha512_decrypt(key_b64: str, iv_b64: str, ct_b64: str) -> tuple:
    key = b64d(key_b64)
    iv = b64d(iv_b64)
    ciphertext = b64d(ct_b64)

    cipher = AES.new(key, AES.MODE_OFB, iv)
    decrypted = cipher.decrypt(ciphertext)

    # [AI 활용] 복호문 전체를 먼저 UTF-8로 디코딩하면 암호문 변조 시 해시 비교 전에
    # UnicodeDecodeError가 발생하는 문제를 해결하기 위해, 5주차 AES_with_SHA.py 실습과 같이
    # bytes 단위로 해시를 먼저 비교하고 검증을 통과한 경우에만 디코딩하도록 AI가 추천하여 수정함.
    rec_hash = decrypted[:128]
    rec_msg = decrypted[128:]
    calc_hash = SHA512.new(rec_msg).hexdigest().encode('ascii')

    if rec_hash != calc_hash:
        return False, ""
    return True, rec_msg.decode('utf-8')


def calc_sha512(message: str) -> str:
    return SHA512.new(message.encode('utf-8')).hexdigest()


def generate_hmac(secret_key: str, message: str) -> str:
    h = HMAC.new(secret_key.encode('utf-8'), digestmod=SHA256)
    h.update(message.encode('utf-8'))
    return h.hexdigest()


def verify_hmac(secret_key: str, message: str, tag_hex: str) -> bool:
    h = HMAC.new(secret_key.encode('utf-8'), digestmod=SHA256)
    h.update(message.encode('utf-8'))
    try:
        h.hexverify(tag_hex)
        return True
    except ValueError:
        return False


def generate_rsa_keypair(bit_length: int = 2048) -> dict:
    key_obj = RSA.generate(bit_length)
    return {
        "private": key_obj.exportKey('PEM').decode('ascii'),
        "public": key_obj.publickey().exportKey('PEM').decode('ascii')
    }


def rsa_encrypt_oaep(pub_key_pem: str, plaintext: str) -> str:
    pub_key = RSA.importKey(pub_key_pem)
    cipher = PKCS1_OAEP.new(pub_key)
    raw_data = plaintext.encode('utf-8')
    # [AI 활용] 단순 문자열 글자 수 len() 검증 시 한글 입력(1글자당 3바이트)에서 214바이트를
    # 초과하여 오류가 나는 문제를 방지하기 위해, UTF-8 바이트 단위 길이 검증 방식을 AI가 추천하여 적용함.
    if len(raw_data) > 214:
        raise ValueError(f"입력 크기 초과: 최대 214바이트만 지원합니다 (현재: {len(raw_data)}B)")
    return b64e(cipher.encrypt(raw_data))


def rsa_decrypt_oaep(pri_key_pem: str, ct_b64: str) -> str:
    pri_key = RSA.importKey(pri_key_pem)
    cipher = PKCS1_OAEP.new(pri_key)
    return cipher.decrypt(b64d(ct_b64)).decode('utf-8')


def rsa_sign_message(pri_key_pem: str, message: str) -> str:
    pri_key = RSA.importKey(pri_key_pem)
    h = SHA512.new(message.encode('utf-8'))
    signer = PKCS1_v1_5.new(pri_key)
    return b64e(signer.sign(h))


def rsa_verify_signature(pub_key_pem: str, message: str, sig_b64: str) -> bool:
    try:
        pub_key = RSA.importKey(pub_key_pem)
        h = SHA512.new(message.encode('utf-8'))
        verifier = PKCS1_v1_5.new(pub_key)
        return verifier.verify(h, b64d(sig_b64))
    except Exception:
        return False


def hybrid_encrypt_packet(alice_pri_pem: str, bob_pub_pem: str, plaintext: str) -> str:
    raw_bytes = plaintext.encode('utf-8')

    a_pri = RSA.importKey(alice_pri_pem)
    sig = PKCS1_v1_5.new(a_pri).sign(SHA512.new(raw_bytes))

    session_key = get_random_bytes(32)
    iv = get_random_bytes(16)

    payload = sig + b'$*****$' + raw_bytes
    aes_ciphertext = AES.new(session_key, AES.MODE_OFB, iv).encrypt(payload)

    b_pub = RSA.importKey(bob_pub_pem)
    enc_session_key = PKCS1_OAEP.new(b_pub).encrypt(session_key)

    packet = iv + enc_session_key + aes_ciphertext
    return b64e(packet)


def hybrid_decrypt_packet(bob_pri_pem: str, alice_pub_pem: str, packet_b64: str) -> tuple:
    packet = b64d(packet_b64)
    iv = packet[:16]
    enc_session_key = packet[16:272]
    aes_ciphertext = packet[272:]

    b_pri = RSA.importKey(bob_pri_pem)
    session_key = PKCS1_OAEP.new(b_pri).decrypt(enc_session_key)

    decrypted_payload = AES.new(session_key, AES.MODE_OFB, iv).decrypt(aes_ciphertext)
    sig, plain_bytes = decrypted_payload.split(b'$*****$', 1)

    a_pub = RSA.importKey(alice_pub_pem)
    is_valid = PKCS1_v1_5.new(a_pub).verify(SHA512.new(plain_bytes), sig)

    # [AI 활용] 서명 검증에 실패한(변조된) 평문까지 디코딩하면 UnicodeDecodeError가 먼저 발생하므로,
    # 검증을 통과한 경우에만 디코딩하도록 AI가 추천하여 수정함.
    if not is_valid:
        return False, ""
    return True, plain_bytes.decode('utf-8')


def dh_generate_public_value(g: int, secret_exp: int, p: int) -> int:
    return pow(g, secret_exp, p)


def dh_compute_shared_secret(public_in: int, secret_exp: int, p: int) -> int:
    return pow(public_in, secret_exp, p)


# [AI 활용] 기존 텍스트 단위 AES-GCM 실습 방식을 웹 브라우저 환경에서 임의의 파일 단위 암복호화로 확장하기 위해,
# 4대 암호화 요소(salt, nonce, tag, ciphertext)와 원본 파일명을 단일 JSON 메타데이터 패키지로 구성하는 방식을 AI가 추천하여 적용함.
def encrypt_file_to_json(file_bytes: bytes, filename: str, password: str) -> str:
    salt = get_random_bytes(16)
    key = scrypt(password.encode('utf-8'), salt, 32, N=2 ** 14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(file_bytes)

    pkg = {
        "version": "1.0",
        "filename": filename,
        "algorithm": "AES-256-GCM",
        "kdf": "scrypt",
        "salt_b64": b64e(salt),
        "nonce_b64": b64e(cipher.nonce),
        "tag_b64": b64e(tag),
        "ciphertext_b64": b64e(ciphertext)
    }
    return json.dumps(pkg, indent=2)


def decrypt_file_from_json(json_str: str, password: str) -> tuple:
    pkg = json.loads(json_str)
    salt = b64d(pkg["salt_b64"])
    nonce = b64d(pkg["nonce_b64"])
    tag = b64d(pkg["tag_b64"])
    ciphertext = b64d(pkg["ciphertext_b64"])
    filename = pkg.get("filename", "recovered_file.bin")

    key = scrypt(password.encode('utf-8'), salt, 32, N=2 ** 14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    recovered_bytes = cipher.decrypt_and_verify(ciphertext, tag)
    return filename, recovered_bytes