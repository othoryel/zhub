"""Authenticated, password-encrypted export of user settings and VPN profiles."""
import hashlib
import json
import secrets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC=b'ZHUBBK1\0'
MAX_BACKUP_SIZE=1_048_576
SALT_SIZE=16
NONCE_SIZE=12
PASSWORD_MIN_LENGTH=12


def snapshot_settings(state):
    keys = (
        'profiles', 'rules', 'default_route', 'services', 'auto', 'auto_strategy',
        'favorites', 'favorite_services', 'notifications', 'simple_mode',
        'check_interval_minutes', 'custom_domains',
    )
    defaults = {'auto_strategy': True, 'check_interval_minutes': 60, 'custom_domains': []}
    payload = {key: state.get(key, defaults[key]) if key in defaults else state.get(key) for key in keys}
    if payload['check_interval_minutes'] is None:
        payload['check_interval_minutes'] = 60
    if payload['custom_domains'] is None:
        payload['custom_domains'] = []
    payload['schema'] = 1
    return payload


def _key(passphrase,salt):
    if not isinstance(passphrase,str) or len(passphrase)<PASSWORD_MIN_LENGTH:
        raise ValueError(f'Пароль должен содержать не меньше {PASSWORD_MIN_LENGTH} символов.')
    try:password=passphrase.encode('utf-8')
    except UnicodeEncodeError as error:raise ValueError('Пароль содержит неподдерживаемые символы.') from error
    return hashlib.scrypt(password,salt=salt,n=2**15,r=8,p=1,dklen=32,maxmem=64*1024*1024)


def encrypt_backup(payload,passphrase):
    if not isinstance(payload,dict):raise ValueError('Данные резервной копии некорректны.')
    plain=json.dumps(payload,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    if len(plain)>MAX_BACKUP_SIZE-(len(MAGIC)+SALT_SIZE+NONCE_SIZE+16):
        raise ValueError('Резервная копия слишком большая.')
    salt=secrets.token_bytes(SALT_SIZE);nonce=secrets.token_bytes(NONCE_SIZE)
    header=MAGIC+salt+nonce
    return header+AESGCM(_key(passphrase,salt)).encrypt(nonce,plain,header)


def decrypt_backup(blob,passphrase):
    if not isinstance(blob,bytes) or len(blob)>MAX_BACKUP_SIZE:
        raise ValueError('Размер резервной копии некорректен.')
    header_size=len(MAGIC)+SALT_SIZE+NONCE_SIZE
    if len(blob)<header_size+16 or not blob.startswith(MAGIC):
        raise ValueError('Формат резервной копии не распознан.')
    salt=blob[len(MAGIC):len(MAGIC)+SALT_SIZE]
    nonce=blob[len(MAGIC)+SALT_SIZE:header_size]
    header=blob[:header_size]
    try:plain=AESGCM(_key(passphrase,salt)).decrypt(nonce,blob[header_size:],header)
    except InvalidTag as error:raise ValueError('Неверный пароль или файл повреждён.') from error
    try:payload=json.loads(plain)
    except (UnicodeDecodeError,json.JSONDecodeError) as error:raise ValueError('Файл резервной копии повреждён.') from error
    if not isinstance(payload,dict) or payload.get('schema')!=1:
        raise ValueError('Версия резервной копии не поддерживается.')
    return payload
