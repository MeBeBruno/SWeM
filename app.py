import base64
import fnmatch
import hashlib
import hmac
import io
import ipaddress
import json
import mimetypes
import os
import posixpath
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import pyotp
import qrcode
import qrcode.image.svg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from flask import (
	Flask,
	Response,
	jsonify,
	redirect,
	render_template,
	request,
	session,
	url_for,
)

BASE_DIR = Path(__file__).resolve().parent
VAULT_DIR = Path(os.environ.get('SWEM_VAULT_DIR', BASE_DIR / 'swem_vault'))
META_FILE = VAULT_DIR / 'meta.json'
STATE_FILE = VAULT_DIR / 'state.enc'
BLOBS_DIR = VAULT_DIR / 'blobs'
LOGS_DIR = VAULT_DIR / 'logs'

SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
MAX_LOG_ENTRIES = 2000
MAX_UPLOAD_BYTES = 100 * 1024 * 1024

AUTO_TEMP_BLOCK_MINUTES = 15
AUTO_PERM_STRIKES = 3
GIT_LIVE_INTERVAL_SECONDS = 120

SLUG_PATTERN = re.compile(r'^[a-z0-9][a-z0-9_-]{0,62}$')
GIT_URL_PATTERN = re.compile(r'^(https?://|git@|ssh://)[^\s]+$')
RESERVED_SLUGS = {'_swem', 'favicon.ico', 'robots.txt'}
VALID_ACCESS_MODES = {'open', 'closed', 'password', 'password_totp', 'totp_only'}
VALID_GIT_MODES = {'none', 'once', 'live'}
ERROR_CODES = ('400', '401', '403', '404', '429', '500', '502', '503')

TEXT_EXTENSIONS = {
	'.html', '.htm', '.css', '.js', '.mjs', '.cjs', '.json', '.txt', '.md',
	'.svg', '.xml', '.csv', '.yml', '.yaml', '.toml', '.ini', '.conf',
	'.webmanifest', '.ts', '.tsx', '.jsx', '.sql', '.sh', '.py', '.robots',
	'.map', '.rss', '.atom', '.ics', '.vcf',
}
IMAGE_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.avif'}

app = Flask(__name__, static_url_path='/_swem/static')
app.secret_key = os.environ.get('SWEM_SECRET_KEY') or secrets.token_bytes(32)
app.config['MAX_CONTENT_LENGTH'] = MAX_UPLOAD_BYTES
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_NAME'] = 'swem_session'
if os.environ.get('SWEM_SECURE_COOKIES', '0') == '1':
	app.config['SESSION_COOKIE_SECURE'] = True

VAULT_LOCK = threading.RLock()
VAULT_KEY = None
VAULT_STATE = None
PENDING_SETUPS = {}
RATE_LIMITS = {}
USED_TOTP_CODES = {}
GIT_SYNC_THREAD_STARTED = False


def utc_now():
	return datetime.now(timezone.utc)


def utc_now_iso():
	return utc_now().isoformat(timespec='seconds')


def ensure_vault_dirs():
	VAULT_DIR.mkdir(parents=True, exist_ok=True)
	BLOBS_DIR.mkdir(parents=True, exist_ok=True)
	LOGS_DIR.mkdir(parents=True, exist_ok=True)


def vault_exists():
	return META_FILE.exists() and STATE_FILE.exists()


def atomic_write_bytes(target_path, data):
	target_path.parent.mkdir(parents=True, exist_ok=True)
	temp_path = target_path.with_suffix(target_path.suffix + f'.{secrets.token_hex(6)}.tmp')
	with open(temp_path, 'wb') as handle:
		handle.write(data)
		handle.flush()
		os.fsync(handle.fileno())
	os.replace(temp_path, target_path)


def derive_scrypt_key(secret_text, salt):
	kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
	return kdf.derive(secret_text.encode('utf-8'))


def encrypt_bytes(key, plaintext, aad):
	nonce = secrets.token_bytes(12)
	ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
	return nonce + ciphertext


def decrypt_bytes(key, payload, aad):
	if len(payload) < 28:
		raise InvalidTag()
	nonce = payload[:12]
	ciphertext = payload[12:]
	return AESGCM(key).decrypt(nonce, ciphertext, aad)


def hash_secret_with_salt(secret_text, salt_bytes=None):
	salt = salt_bytes if salt_bytes is not None else secrets.token_bytes(16)
	digest = derive_scrypt_key(secret_text, salt)
	return base64.b64encode(salt).decode('ascii'), base64.b64encode(digest).decode('ascii')


def verify_secret_with_salt(secret_text, salt_b64, hash_b64):
	try:
		salt = base64.b64decode(salt_b64.encode('ascii'))
		expected = base64.b64decode(hash_b64.encode('ascii'))
		actual = derive_scrypt_key(secret_text, salt)
		return hmac.compare_digest(actual, expected)
	except Exception:
		return False


def hash_recovery_code(code):
	normalized = re.sub(r'[^A-Z0-9]', '', code.upper())
	return hashlib.sha256(normalized.encode('utf-8')).hexdigest()


def generate_recovery_codes(count=8):
	codes = []
	alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
	for _ in range(count):
		parts = [
			''.join(secrets.choice(alphabet) for _ in range(4))
			for _ in range(3)
		]
		codes.append('-'.join(parts))
	return codes


def generate_qr_svg(uri):
	qr = qrcode.QRCode(border=2, box_size=8)
	qr.add_data(uri)
	qr.make(fit=True)
	img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
	buffer = io.BytesIO()
	img.save(buffer)
	return buffer.getvalue().decode('utf-8')


def validate_password_strength(password):
	if len(password) < 12:
		return 'Password must be at least 12 characters.'
	if not re.search(r'[A-Z]', password):
		return 'Password needs an uppercase letter.'
	if not re.search(r'[a-z]', password):
		return 'Password needs a lowercase letter.'
	if not re.search(r'[0-9]', password):
		return 'Password needs a number.'
	if not re.search(r'[^A-Za-z0-9]', password):
		return 'Password needs a symbol.'
	return None


def verify_totp_with_replay_guard(scope, secret, raw_code):
	code = re.sub(r'\s+', '', raw_code or '')
	if not re.fullmatch(r'\d{6}', code):
		return False
	totp = pyotp.TOTP(secret)
	now_ts = int(time.time())
	current_step = now_ts // 30
	matched_step = None
	for offset in (-1, 0, 1):
		candidate_ts = (current_step + offset) * 30
		if hmac.compare_digest(totp.at(candidate_ts), code):
			matched_step = current_step + offset
			break
	if matched_step is None:
		return False
	with VAULT_LOCK:
		expired = [k for k, v in USED_TOTP_CODES.items() if now_ts - v > 120]
		for key in expired:
			USED_TOTP_CODES.pop(key, None)
		replay_key = (scope, matched_step, code)
		if replay_key in USED_TOTP_CODES:
			return False
		USED_TOTP_CODES[replay_key] = now_ts
	return True


def get_client_ip():
	forwarded = request.headers.get('X-Forwarded-For', '')
	if forwarded:
		return forwarded.split(',')[0].strip()
	return request.remote_addr or '127.0.0.1'


def ensure_state_defaults():
	if VAULT_STATE is None:
		return
	VAULT_STATE.setdefault('projects', {})
	VAULT_STATE.setdefault('ip_blocks', {})
	VAULT_STATE.setdefault('ip_strikes', {})
	VAULT_STATE.setdefault('error_pages', {})
	for project in VAULT_STATE['projects'].values():
		project.setdefault('git_url', '')
		project.setdefault('git_branch', '')
		project.setdefault('git_mode', 'none')
		project.setdefault('git_last_sync', '')
		project.setdefault('git_last_error', '')


def save_vault_state():
	with VAULT_LOCK:
		if VAULT_KEY is None or VAULT_STATE is None:
			raise RuntimeError('Vault is locked')
		raw = json.dumps(VAULT_STATE, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
		encrypted = encrypt_bytes(VAULT_KEY, raw, b'swem:state:v1')
		atomic_write_bytes(STATE_FILE, encrypted)


def unlock_vault_with_password(password):
	global VAULT_KEY, VAULT_STATE
	if not vault_exists():
		return False
	with VAULT_LOCK:
		meta = json.loads(META_FILE.read_text(encoding='utf-8'))
		salt = base64.b64decode(meta['salt'].encode('ascii'))
		wrapped = base64.b64decode(meta['wrapped_key'].encode('ascii'))
		kek = derive_scrypt_key(password, salt)
		try:
			master_key = decrypt_bytes(kek, wrapped, b'swem:master_key:v1')
		except InvalidTag:
			return False
		state_raw = decrypt_bytes(master_key, STATE_FILE.read_bytes(), b'swem:state:v1')
		VAULT_KEY = master_key
		VAULT_STATE = json.loads(state_raw.decode('utf-8'))
		ensure_state_defaults()
		start_git_sync_worker()
		return True


def lock_vault_memory():
	global VAULT_KEY, VAULT_STATE
	with VAULT_LOCK:
		VAULT_KEY = None
		VAULT_STATE = None


def validate_ip_pattern(pattern):
	cleaned = (pattern or '').strip()
	if not cleaned or len(cleaned) > 64:
		raise ValueError('Invalid IP or pattern.')
	if '*' in cleaned or '?' in cleaned:
		if not re.fullmatch(r'[0-9a-fA-F:.\*\?]+', cleaned):
			raise ValueError('Invalid wildcard pattern.')
		return cleaned
	if '/' in cleaned:
		ipaddress.ip_network(cleaned, strict=False)
		return cleaned
	ipaddress.ip_address(cleaned)
	return cleaned


def ip_matches_pattern(client_ip, pattern):
	if client_ip == pattern:
		return True
	if '*' in pattern or '?' in pattern:
		return fnmatch.fnmatch(client_ip, pattern)
	if '/' in pattern:
		try:
			return ipaddress.ip_address(client_ip) in ipaddress.ip_network(pattern, strict=False)
		except ValueError:
			return False
	return False


def get_active_ip_block(client_ip):
	with VAULT_LOCK:
		if not VAULT_STATE:
			return None
		blocks = VAULT_STATE.get('ip_blocks', {})
		now = utc_now()
		expired_ids = []
		matched = None
		for block_id, rule in blocks.items():
			expires_at = rule.get('expires_at')
			if expires_at:
				try:
					exp_dt = datetime.fromisoformat(expires_at)
					if exp_dt <= now:
						expired_ids.append(block_id)
						continue
				except ValueError:
					expired_ids.append(block_id)
					continue
			if matched is None and ip_matches_pattern(client_ip, rule.get('pattern', '')):
				matched = rule
		if expired_ids:
			for bid in expired_ids:
				blocks.pop(bid, None)
			save_vault_state()
		return matched


def auto_block_ip(client_ip, reason='Too many failed attempts'):
	with VAULT_LOCK:
		if not VAULT_STATE:
			return
		strikes_map = VAULT_STATE.setdefault('ip_strikes', {})
		strikes = strikes_map.get(client_ip, 0) + 1
		strikes_map[client_ip] = strikes
		permanent = strikes >= AUTO_PERM_STRIKES
		expires_at = None if permanent else (utc_now() + timedelta(minutes=AUTO_TEMP_BLOCK_MINUTES)).isoformat(timespec='seconds')
		blocks = VAULT_STATE.setdefault('ip_blocks', {})
		existing_id = None
		for bid, rule in blocks.items():
			if rule.get('pattern') == client_ip:
				existing_id = bid
				break
		block_id = existing_id or uuid.uuid4().hex
		blocks[block_id] = {
			'id': block_id,
			'pattern': client_ip,
			'reason': reason,
			'source': 'auto',
			'permanent': permanent,
			'strikes': strikes,
			'created_at': utc_now_iso(),
			'expires_at': expires_at,
		}
		save_vault_state()


def check_rate_limit(bucket, limit=8, window_seconds=300):
	now = time.time()
	ip = get_client_ip()
	key = (bucket, ip)
	with VAULT_LOCK:
		timestamps = [ts for ts in RATE_LIMITS.get(key, []) if now - ts < window_seconds]
		RATE_LIMITS[key] = timestamps
		if len(timestamps) >= limit:
			auto_block_ip(ip, f'Rate limit ({bucket})')
			return False
		return True


def record_failed_attempt(bucket):
	now = time.time()
	ip = get_client_ip()
	key = (bucket, ip)
	with VAULT_LOCK:
		timestamps = RATE_LIMITS.get(key, [])
		timestamps.append(now)
		RATE_LIMITS[key] = timestamps
		if len(timestamps) >= 8:
			auto_block_ip(ip, f'Failed auth ({bucket})')


def clear_failed_attempts(bucket):
	key = (bucket, get_client_ip())
	with VAULT_LOCK:
		RATE_LIMITS.pop(key, None)


def render_error_response(status_code, default_message, project=None):
	variables = {
		'status': str(status_code),
		'message': default_message,
		'path': request.path,
		'project': project['name'] if project else 'SWeM',
		'url_id': project['url_id'] if project else '',
		'ip': get_client_ip(),
		'timestamp': utc_now_iso(),
	}
	template_html = None
	with VAULT_LOCK:
		if project and VAULT_KEY is not None:
			entries = project.get('entries', {})
			for candidate in (f'{status_code}.html', f'_errors/{status_code}.html'):
				entry = entries.get(candidate)
				if entry and entry['type'] == 'file':
					try:
						template_html = read_encrypted_blob(project['id'], entry['blob_id']).decode('utf-8', errors='replace')
						break
					except Exception:
						pass
		if template_html is None and VAULT_STATE:
			custom_global = VAULT_STATE.get('error_pages', {}).get(str(status_code))
			if custom_global:
				template_html = custom_global

	if template_html is not None:
		rendered = template_html
		for key, val in variables.items():
			rendered = rendered.replace('{{' + key + '}}', val).replace('{{ ' + key + ' }}', val)
		return Response(rendered, status=status_code, mimetype='text/html')

	fallback = (
		f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
		f'<meta name="viewport" content="width=device-width,initial-scale=1">'
		f'<title>{status_code}</title>'
		f'<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;'
		f'font-family:ui-sans-serif,system-ui,sans-serif;background:#fafafa;color:#111}}'
		f'.box{{text-align:center;padding:32px}}h1{{margin:0 0 8px;font-size:42px;font-weight:600}}'
		f'p{{margin:0;color:#666;font-size:14px}}</style></head>'
		f'<body><div class="box"><h1>{status_code}</h1><p>{default_message}</p></div></body></html>'
	)
	return Response(fallback, status=status_code, mimetype='text/html')


def write_encrypted_blob(project_id, blob_id, content_bytes):
	with VAULT_LOCK:
		aad = f'swem:blob:{project_id}:{blob_id}'.encode('utf-8')
		encrypted = encrypt_bytes(VAULT_KEY, content_bytes, aad)
		atomic_write_bytes(BLOBS_DIR / f'{blob_id}.enc', encrypted)


def read_encrypted_blob(project_id, blob_id):
	with VAULT_LOCK:
		blob_path = BLOBS_DIR / f'{blob_id}.enc'
		aad = f'swem:blob:{project_id}:{blob_id}'.encode('utf-8')
		return decrypt_bytes(VAULT_KEY, blob_path.read_bytes(), aad)


def delete_encrypted_blob(blob_id):
	if not blob_id:
		return
	blob_path = BLOBS_DIR / f'{blob_id}.enc'
	try:
		blob_path.unlink(missing_ok=True)
	except OSError:
		pass


def read_project_logs(project_id):
	with VAULT_LOCK:
		log_path = LOGS_DIR / f'{project_id}.enc'
		if not log_path.exists():
			return []
		aad = f'swem:logs:{project_id}'.encode('utf-8')
		raw = decrypt_bytes(VAULT_KEY, log_path.read_bytes(), aad)
		return json.loads(raw.decode('utf-8'))


def write_project_logs(project_id, logs):
	with VAULT_LOCK:
		log_path = LOGS_DIR / f'{project_id}.enc'
		aad = f'swem:logs:{project_id}'.encode('utf-8')
		raw = json.dumps(logs[-MAX_LOG_ENTRIES:], ensure_ascii=False, separators=(',', ':')).encode('utf-8')
		encrypted = encrypt_bytes(VAULT_KEY, raw, aad)
		atomic_write_bytes(log_path, encrypted)


def append_project_log(project_id, status_code, method, req_path, duration_ms, detail=''):
	with VAULT_LOCK:
		if VAULT_KEY is None:
			return
		logs = read_project_logs(project_id)
		logs.append({
			'timestamp': utc_now_iso(),
			'status': status_code,
			'method': method,
			'path': req_path,
			'ip': get_client_ip(),
			'user_agent': (request.headers.get('User-Agent') or '')[:200],
			'duration_ms': round(duration_ms, 2),
			'detail': detail,
		})
		write_project_logs(project_id, logs)


def normalize_rel_path(raw_path):
	cleaned = (raw_path or '').replace('\\', '/').strip('/')
	if not cleaned:
		return ''
	if '\x00' in cleaned:
		raise ValueError('Invalid path.')
	parts = []
	for part in cleaned.split('/'):
		if not part or part == '.':
			continue
		if part == '..':
			raise ValueError('Invalid path.')
		parts.append(part)
	return '/'.join(parts)


def validate_entry_name(name):
	cleaned = (name or '').strip()
	if not cleaned or cleaned in {'.', '..'}:
		raise ValueError('Invalid name.')
	if '/' in cleaned or '\\' in cleaned or '\x00' in cleaned:
		raise ValueError('Name cannot contain path separators.')
	return cleaned


def validate_url_id(raw_slug):
	slug = (raw_slug or '').strip().lower()
	if not SLUG_PATTERN.fullmatch(slug):
		raise ValueError('URL ID may only contain lowercase letters, numbers, hyphens, and underscores.')
	if slug in RESERVED_SLUGS:
		raise ValueError('This URL ID is reserved.')
	return slug


def ensure_parent_folders(entries, rel_path):
	parts = rel_path.split('/')[:-1]
	now = utc_now_iso()
	accumulated = []
	for part in parts:
		accumulated.append(part)
		folder_path = '/'.join(accumulated)
		if folder_path not in entries:
			entries[folder_path] = {
				'type': 'folder',
				'blob_id': None,
				'size': 0,
				'mime': 'inode/directory',
				'created_at': now,
				'updated_at': now,
			}
		elif entries[folder_path]['type'] != 'folder':
			raise ValueError(f'Path conflict with file: {folder_path}')


def make_unique_path(entries, target_path):
	if target_path not in entries:
		return target_path
	parent = posixpath.dirname(target_path)
	basename = posixpath.basename(target_path)
	is_file = entries[target_path]['type'] == 'file'
	if is_file and '.' in basename and not basename.startswith('.'):
		stem, ext = basename.rsplit('.', 1)
		ext = '.' + ext
	else:
		stem, ext = basename, ''
	counter = 1
	while True:
		suffix = ' (copy)' if counter == 1 else f' (copy {counter})'
		candidate_name = f'{stem}{suffix}{ext}'
		candidate = posixpath.join(parent, candidate_name) if parent else candidate_name
		if candidate not in entries:
			return candidate
		counter += 1


def is_text_editable(path_str, raw_bytes=None):
	ext = posixpath.splitext(path_str.lower())[1]
	if ext in TEXT_EXTENSIONS:
		return True
	if raw_bytes is not None and len(raw_bytes) <= 1024 * 1024:
		try:
			raw_bytes.decode('utf-8')
			return b'\x00' not in raw_bytes
		except UnicodeDecodeError:
			return False
	return False


def is_image_path(path_str):
	ext = posixpath.splitext(path_str.lower())[1]
	return ext in IMAGE_EXTENSIONS


def sync_project_from_git(project_id):
	with VAULT_LOCK:
		if not VAULT_STATE or project_id not in VAULT_STATE['projects']:
			raise ValueError('Project not found.')
		project = VAULT_STATE['projects'][project_id]
		git_url = (project.get('git_url') or '').strip()
		git_branch = (project.get('git_branch') or '').strip()
		if not git_url:
			raise ValueError('No Git URL configured.')

	temp_dir = tempfile.mkdtemp(prefix='swem_git_')
	try:
		cmd = ['git', 'clone', '--depth', '1']
		if git_branch:
			cmd.extend(['--branch', git_branch])
		cmd.extend([git_url, temp_dir])
		result = subprocess.run(
			cmd,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			timeout=90,
			env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'},
		)
		if result.returncode != 0:
			err_msg = (result.stderr or result.stdout or 'Git clone failed').strip()[:240]
			with VAULT_LOCK:
				if VAULT_STATE and project_id in VAULT_STATE['projects']:
					VAULT_STATE['projects'][project_id]['git_last_error'] = err_msg
					save_vault_state()
			raise RuntimeError(err_msg)

		new_entries = {}
		new_blobs = {}
		now = utc_now_iso()
		root_path = Path(temp_dir)
		for current, dirs, files in os.walk(root_path):
			dirs[:] = [d for d in dirs if d != '.git']
			rel_dir = Path(current).relative_to(root_path).as_posix()
			if rel_dir != '.':
				new_entries[rel_dir] = {
					'type': 'folder',
					'blob_id': None,
					'size': 0,
					'mime': 'inode/directory',
					'created_at': now,
					'updated_at': now,
				}
			for fname in files:
				fpath = Path(current) / fname
				if fpath.is_symlink():
					continue
				rel_file = fpath.relative_to(root_path).as_posix()
				data_bytes = fpath.read_bytes()
				blob_id = uuid.uuid4().hex
				new_blobs[blob_id] = data_bytes
				mime = mimetypes.guess_type(rel_file)[0] or 'application/octet-stream'
				new_entries[rel_file] = {
					'type': 'file',
					'blob_id': blob_id,
					'size': len(data_bytes),
					'mime': mime,
					'created_at': now,
					'updated_at': now,
				}

		with VAULT_LOCK:
			if not VAULT_STATE or project_id not in VAULT_STATE['projects']:
				return 0
			project = VAULT_STATE['projects'][project_id]
			old_blobs = [e['blob_id'] for e in project.get('entries', {}).values() if e.get('blob_id')]
			for blob_id, data_bytes in new_blobs.items():
				write_encrypted_blob(project_id, blob_id, data_bytes)
			project['entries'] = new_entries
			project['git_last_sync'] = now
			project['git_last_error'] = ''
			if project.get('git_mode') == 'once':
				project['git_mode'] = 'none'
			touch_project(project)
			save_vault_state()
			for old_id in old_blobs:
				delete_encrypted_blob(old_id)
		return len(new_blobs)
	finally:
		shutil.rmtree(temp_dir, ignore_errors=True)


def git_sync_loop():
	while True:
		time.sleep(GIT_LIVE_INTERVAL_SECONDS)
		live_ids = []
		with VAULT_LOCK:
			if VAULT_STATE and VAULT_KEY is not None:
				for pid, proj in VAULT_STATE.get('projects', {}).items():
					if proj.get('git_mode') == 'live' and proj.get('git_url'):
						live_ids.append(pid)
		for pid in live_ids:
			try:
				sync_project_from_git(pid)
			except Exception:
				pass


def start_git_sync_worker():
	global GIT_SYNC_THREAD_STARTED
	if GIT_SYNC_THREAD_STARTED:
		return
	GIT_SYNC_THREAD_STARTED = True
	worker = threading.Thread(target=git_sync_loop, daemon=True)
	worker.start()


def get_sorted_projects():
	with VAULT_LOCK:
		if not VAULT_STATE:
			return []
		projects = list(VAULT_STATE['projects'].values())
		projects.sort(key=lambda item: item.get('last_used', ''), reverse=True)
		return [serialize_project_summary(p) for p in projects]


def serialize_project_summary(project):
	entries = project.get('entries', {})
	file_count = sum(1 for e in entries.values() if e['type'] == 'file')
	folder_count = sum(1 for e in entries.values() if e['type'] == 'folder')
	total_size = sum(e.get('size', 0) for e in entries.values() if e['type'] == 'file')
	return {
		'id': project['id'],
		'name': project['name'],
		'url_id': project['url_id'],
		'access_mode': project['access_mode'],
		'has_password': bool(project.get('password_hash')),
		'has_totp': bool(project.get('totp_secret')),
		'git_url': project.get('git_url', ''),
		'git_branch': project.get('git_branch', ''),
		'git_mode': project.get('git_mode', 'none'),
		'git_last_sync': project.get('git_last_sync', ''),
		'git_last_error': project.get('git_last_error', ''),
		'created_at': project.get('created_at', ''),
		'last_used': project.get('last_used', ''),
		'file_count': file_count,
		'folder_count': folder_count,
		'total_size': total_size,
	}


def touch_project(project):
	project['last_used'] = utc_now_iso()


def get_csrf_token():
	token = session.get('csrf_token')
	if not token:
		token = secrets.token_urlsafe(32)
		session['csrf_token'] = token
	return token


def verify_csrf():
	expected = session.get('csrf_token', '')
	provided = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token') or ''
	if not expected or not provided or not hmac.compare_digest(expected, provided):
		return False
	return True


def is_admin_authenticated():
	return bool(session.get('admin_authenticated') and VAULT_KEY is not None and VAULT_STATE is not None)


def require_admin_page(fn):
	@wraps(fn)
	def wrapper(*args, **kwargs):
		if not vault_exists():
			return redirect(url_for('setup_page'))
		if not is_admin_authenticated():
			return redirect(url_for('index_route'))
		return fn(*args, **kwargs)
	return wrapper


def require_admin_api(fn):
	@wraps(fn)
	def wrapper(*args, **kwargs):
		if not is_admin_authenticated():
			return jsonify({'error': 'Unauthorized'}), 401
		if request.method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
			if not verify_csrf():
				return jsonify({'error': 'Invalid CSRF token'}), 403
		return fn(*args, **kwargs)
	return wrapper


@app.before_request
def enforce_firewall_and_routes():
	if request.path.startswith('/_swem/static/'):
		return None
	if is_admin_authenticated() and (request.path == '/' or request.path.startswith('/_swem/')):
		return None
	block = get_active_ip_block(get_client_ip())
	if block:
		return render_error_response(403, 'Access blocked.')
	return None


@app.errorhandler(404)
def handle_404(_err):
	return render_error_response(404, 'Not found.')


@app.errorhandler(405)
def handle_405(_err):
	return render_error_response(405, 'Method not allowed.')


@app.errorhandler(500)
def handle_500(_err):
	return render_error_response(500, 'Internal error.')


@app.errorhandler(502)
def handle_502(_err):
	return render_error_response(502, 'Bad gateway.')


@app.errorhandler(503)
def handle_503(_err):
	return render_error_response(503, 'Service unavailable.')


@app.context_processor
def inject_globals():
	return {
		'csrf_token': get_csrf_token(),
		'sidebar_projects': get_sorted_projects() if is_admin_authenticated() else [],
		'error_codes': ERROR_CODES,
	}


@app.after_request
def apply_security_headers(response):
	response.headers['X-Content-Type-Options'] = 'nosniff'
	if request.path == '/' or request.path.startswith('/_swem/'):
		response.headers['X-Frame-Options'] = 'DENY'
		response.headers['Referrer-Policy'] = 'no-referrer'
		response.headers['Cache-Control'] = 'no-store'
		response.headers['Content-Security-Policy'] = (
			"default-src 'self'; "
			"script-src 'self'; "
			"style-src 'self' 'unsafe-inline'; "
			"img-src 'self' data: blob:; "
			"object-src 'none'; "
			"base-uri 'self'; "
			"frame-ancestors 'none'"
		)
	else:
		response.headers['Referrer-Policy'] = 'same-origin'
	return response


def purge_expired_setups():
	now = time.time()
	expired = [k for k, v in PENDING_SETUPS.items() if now - v['created'] > 900]
	for key in expired:
		PENDING_SETUPS.pop(key, None)


@app.route('/', methods=['GET'])
def index_route():
	if not vault_exists():
		return redirect(url_for('setup_page'))
	if not is_admin_authenticated():
		return render_template('login.html', error=None, use_recovery=False)
	return render_template('dashboard.html', projects=get_sorted_projects(), active_project_id=None)


@app.route('/_swem/setup', methods=['GET', 'POST'])
def setup_page():
	if vault_exists():
		return redirect(url_for('index_route'))
	with VAULT_LOCK:
		purge_expired_setups()
	if request.method == 'GET':
		setup_id = session.get('pending_setup_id')
		pending = PENDING_SETUPS.get(setup_id) if setup_id else None
		if pending:
			uri = pyotp.TOTP(pending['totp_secret']).provisioning_uri(name='Admin', issuer_name='SWeM')
			return render_template(
				'setup.html',
				step=2,
				error=None,
				totp_secret=pending['totp_secret'],
				qr_svg=generate_qr_svg(uri),
				recovery_codes=pending['recovery_codes'],
			)
		return render_template('setup.html', step=1, error=None)

	if not verify_csrf():
		return render_template('setup.html', step=1, error='Invalid security token.'), 403

	action = request.form.get('action', 'set_password')
	if action == 'reset_setup':
		setup_id = session.pop('pending_setup_id', None)
		if setup_id:
			PENDING_SETUPS.pop(setup_id, None)
		return redirect(url_for('setup_page'))

	if action == 'set_password':
		pw1 = request.form.get('password', '')
		pw2 = request.form.get('password_confirm', '')
		if pw1 != pw2:
			return render_template('setup.html', step=1, error='Passwords do not match.')
		strength_error = validate_password_strength(pw1)
		if strength_error:
			return render_template('setup.html', step=1, error=strength_error)
		setup_id = secrets.token_urlsafe(24)
		totp_secret = pyotp.random_base32()
		recovery_codes = generate_recovery_codes(8)
		with VAULT_LOCK:
			PENDING_SETUPS[setup_id] = {
				'password': pw1,
				'totp_secret': totp_secret,
				'recovery_codes': recovery_codes,
				'created': time.time(),
			}
		session['pending_setup_id'] = setup_id
		uri = pyotp.TOTP(totp_secret).provisioning_uri(name='Admin', issuer_name='SWeM')
		return render_template(
			'setup.html',
			step=2,
			error=None,
			totp_secret=totp_secret,
			qr_svg=generate_qr_svg(uri),
			recovery_codes=recovery_codes,
		)

	if action == 'verify_totp':
		setup_id = session.get('pending_setup_id')
		pending = PENDING_SETUPS.get(setup_id) if setup_id else None
		if not pending:
			return redirect(url_for('setup_page'))
		saved_codes = request.form.get('saved_codes') == 'on'
		totp_code = request.form.get('totp_code', '')
		uri = pyotp.TOTP(pending['totp_secret']).provisioning_uri(name='Admin', issuer_name='SWeM')
		if not saved_codes:
			return render_template(
				'setup.html',
				step=2,
				error='Confirm recovery codes are saved.',
				totp_secret=pending['totp_secret'],
				qr_svg=generate_qr_svg(uri),
				recovery_codes=pending['recovery_codes'],
			)
		if not verify_totp_with_replay_guard('setup', pending['totp_secret'], totp_code):
			return render_template(
				'setup.html',
				step=2,
				error='Invalid TOTP code.',
				totp_secret=pending['totp_secret'],
				qr_svg=generate_qr_svg(uri),
				recovery_codes=pending['recovery_codes'],
			)
		global VAULT_KEY, VAULT_STATE
		with VAULT_LOCK:
			ensure_vault_dirs()
			master_key = secrets.token_bytes(32)
			salt = secrets.token_bytes(32)
			kek = derive_scrypt_key(pending['password'], salt)
			wrapped_key = encrypt_bytes(kek, master_key, b'swem:master_key:v1')
			meta = {
				'version': 1,
				'kdf': 'scrypt',
				'salt': base64.b64encode(salt).decode('ascii'),
				'wrapped_key': base64.b64encode(wrapped_key).decode('ascii'),
			}
			atomic_write_bytes(META_FILE, json.dumps(meta, indent=2).encode('utf-8'))
			VAULT_KEY = master_key
			VAULT_STATE = {
				'admin_totp_secret': pending['totp_secret'],
				'admin_recovery_hashes': [hash_recovery_code(c) for c in pending['recovery_codes']],
				'projects': {},
				'ip_blocks': {},
				'ip_strikes': {},
				'error_pages': {},
			}
			save_vault_state()
			start_git_sync_worker()
			PENDING_SETUPS.pop(setup_id, None)
		session.clear()
		session['admin_authenticated'] = True
		get_csrf_token()
		return redirect(url_for('index_route'))

	return redirect(url_for('setup_page'))


@app.route('/_swem/login', methods=['POST'])
def login_post():
	if not vault_exists():
		return redirect(url_for('setup_page'))
	if not verify_csrf():
		return render_template('login.html', error='Invalid security token.', use_recovery=False), 403
	use_recovery = request.form.get('use_recovery') == '1'
	if not check_rate_limit('admin_login'):
		return render_template('login.html', error='Too many attempts. IP temporarily blocked.', use_recovery=use_recovery), 429

	password = request.form.get('password', '')
	totp_code = request.form.get('totp_code', '')
	recovery_code = request.form.get('recovery_code', '')

	with VAULT_LOCK:
		already_unlocked = VAULT_KEY is not None and VAULT_STATE is not None
		if already_unlocked:
			meta = json.loads(META_FILE.read_text(encoding='utf-8'))
			salt = base64.b64decode(meta['salt'].encode('ascii'))
			wrapped = base64.b64decode(meta['wrapped_key'].encode('ascii'))
			kek = derive_scrypt_key(password, salt)
			try:
				decrypted_key = decrypt_bytes(kek, wrapped, b'swem:master_key:v1')
				password_ok = hmac.compare_digest(decrypted_key, VAULT_KEY)
			except InvalidTag:
				password_ok = False
		else:
			password_ok = unlock_vault_with_password(password)

		if not password_ok:
			record_failed_attempt('admin_login')
			return render_template('login.html', error='Invalid credentials.', use_recovery=use_recovery), 401

		second_factor_ok = False
		if use_recovery:
			candidate_hash = hash_recovery_code(recovery_code)
			remaining = []
			matched = False
			for stored_hash in VAULT_STATE.get('admin_recovery_hashes', []):
				if not matched and hmac.compare_digest(stored_hash, candidate_hash):
					matched = True
				else:
					remaining.append(stored_hash)
			if matched:
				VAULT_STATE['admin_recovery_hashes'] = remaining
				save_vault_state()
				second_factor_ok = True
		else:
			second_factor_ok = verify_totp_with_replay_guard(
				'admin_login',
				VAULT_STATE['admin_totp_secret'],
				totp_code,
			)

		if not second_factor_ok:
			if not already_unlocked:
				lock_vault_memory()
			record_failed_attempt('admin_login')
			return render_template('login.html', error='Invalid credentials.', use_recovery=use_recovery), 401

	clear_failed_attempts('admin_login')
	session['admin_authenticated'] = True
	get_csrf_token()
	return redirect(url_for('index_route'))


@app.route('/_swem/logout', methods=['POST'])
@require_admin_page
def logout_post():
	if not verify_csrf():
		return redirect(url_for('index_route'))
	if request.form.get('lock_vault') == '1':
		lock_vault_memory()
	session.pop('admin_authenticated', None)
	return redirect(url_for('index_route'))


@app.route('/_swem/project/<project_id>', methods=['GET'])
@require_admin_page
def project_page(project_id):
	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return redirect(url_for('index_route'))
		touch_project(project)
		save_vault_state()
		summary = serialize_project_summary(project)
	return render_template('project.html', project=summary, active_project_id=project_id)


@app.route('/_swem/api/firewall', methods=['GET'])
@require_admin_api
def api_list_blocks():
	with VAULT_LOCK:
		blocks = list(VAULT_STATE.get('ip_blocks', {}).values())
		blocks.sort(key=lambda b: b.get('created_at', ''), reverse=True)
		return jsonify({'blocks': blocks})


@app.route('/_swem/api/firewall', methods=['POST'])
@require_admin_api
def api_add_block():
	data = request.get_json(silent=True) or {}
	try:
		pattern = validate_ip_pattern(data.get('pattern', ''))
	except ValueError as err:
		return jsonify({'error': str(err)}), 400
	duration = data.get('duration_minutes')
	permanent = bool(data.get('permanent', False)) or duration in (None, '', 0, '0')
	reason = (data.get('reason') or 'Manual').strip()[:120]
	expires_at = None
	if not permanent:
		try:
			mins = int(duration)
			if mins < 1:
				raise ValueError()
			expires_at = (utc_now() + timedelta(minutes=mins)).isoformat(timespec='seconds')
		except ValueError:
			return jsonify({'error': 'Invalid duration.'}), 400

	with VAULT_LOCK:
		block_id = uuid.uuid4().hex
		rule = {
			'id': block_id,
			'pattern': pattern,
			'reason': reason,
			'source': 'manual',
			'permanent': permanent,
			'strikes': 0,
			'created_at': utc_now_iso(),
			'expires_at': expires_at,
		}
		VAULT_STATE.setdefault('ip_blocks', {})[block_id] = rule
		save_vault_state()
	return jsonify({'block': rule}), 201


@app.route('/_swem/api/firewall/<block_id>', methods=['DELETE'])
@require_admin_api
def api_delete_block(block_id):
	with VAULT_LOCK:
		removed = VAULT_STATE.get('ip_blocks', {}).pop(block_id, None)
		if not removed:
			return jsonify({'error': 'Not found.'}), 404
		VAULT_STATE.get('ip_strikes', {}).pop(removed.get('pattern', ''), None)
		save_vault_state()
	return jsonify({'deleted': True})


@app.route('/_swem/api/errors', methods=['GET'])
@require_admin_api
def api_get_error_pages():
	with VAULT_LOCK:
		pages = dict(VAULT_STATE.get('error_pages', {}))
	return jsonify({'pages': pages, 'codes': list(ERROR_CODES)})


@app.route('/_swem/api/errors/<code>', methods=['PUT'])
@require_admin_api
def api_save_error_page(code):
	if code not in ERROR_CODES:
		return jsonify({'error': 'Invalid status code.'}), 400
	data = request.get_json(silent=True) or {}
	content = data.get('content', '')
	with VAULT_LOCK:
		pages = VAULT_STATE.setdefault('error_pages', {})
		if content.strip():
			pages[code] = content
		else:
			pages.pop(code, None)
		save_vault_state()
	return jsonify({'code': code, 'saved': True})


@app.route('/_swem/api/projects', methods=['GET'])
@require_admin_api
def api_list_projects():
	return jsonify({'projects': get_sorted_projects()})


@app.route('/_swem/api/projects', methods=['POST'])
@require_admin_api
def api_create_project():
	data = request.get_json(silent=True) or {}
	name = (data.get('name') or '').strip()
	if not name:
		return jsonify({'error': 'Project name required.'}), 400
	try:
		url_id = validate_url_id(data.get('url_id', ''))
	except ValueError as err:
		return jsonify({'error': str(err)}), 400
	access_mode = data.get('access_mode', 'closed')
	if access_mode not in VALID_ACCESS_MODES:
		return jsonify({'error': 'Invalid access mode.'}), 400

	git_url = (data.get('git_url') or '').strip()
	git_branch = (data.get('git_branch') or '').strip()
	git_mode = data.get('git_mode', 'none')
	if git_mode not in VALID_GIT_MODES:
		return jsonify({'error': 'Invalid Git mode.'}), 400
	if git_url and not GIT_URL_PATTERN.match(git_url):
		return jsonify({'error': 'Invalid Git URL.'}), 400
	if not git_url:
		git_mode = 'none'

	password = data.get('password', '')
	if access_mode in {'password', 'password_totp'} and len(password) < 4:
		return jsonify({'error': 'Password must be at least 4 characters.'}), 400

	with VAULT_LOCK:
		for existing in VAULT_STATE['projects'].values():
			if existing['url_id'] == url_id:
				return jsonify({'error': 'URL ID already in use.'}), 409
		project_id = uuid.uuid4().hex
		now = utc_now_iso()
		pw_salt, pw_hash = (None, None)
		if password:
			pw_salt, pw_hash = hash_secret_with_salt(password)
		totp_secret = pyotp.random_base32() if access_mode in {'password_totp', 'totp_only'} else None
		project = {
			'id': project_id,
			'name': name,
			'url_id': url_id,
			'access_mode': access_mode,
			'password_salt': pw_salt,
			'password_hash': pw_hash,
			'totp_secret': totp_secret,
			'auth_version': secrets.token_hex(8),
			'git_url': git_url,
			'git_branch': git_branch,
			'git_mode': git_mode,
			'git_last_sync': '',
			'git_last_error': '',
			'created_at': now,
			'last_used': now,
			'entries': {},
		}
		VAULT_STATE['projects'][project_id] = project
		save_vault_state()

	sync_error = None
	if git_url and git_mode in {'once', 'live'}:
		try:
			sync_project_from_git(project_id)
		except Exception as err:
			sync_error = str(err)

	with VAULT_LOCK:
		project = VAULT_STATE['projects'][project_id]
		summary = serialize_project_summary(project)
		totp_payload = None
		if project.get('totp_secret'):
			uri = pyotp.TOTP(project['totp_secret']).provisioning_uri(name=url_id, issuer_name='SWeM')
			totp_payload = {'secret': project['totp_secret'], 'qr_svg': generate_qr_svg(uri)}
	return jsonify({'project': summary, 'totp': totp_payload, 'sync_error': sync_error}), 201


@app.route('/_swem/api/projects/<project_id>', methods=['PUT'])
@require_admin_api
def api_update_project(project_id):
	data = request.get_json(silent=True) or {}
	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404

		name = (data.get('name') or project['name']).strip()
		if not name:
			return jsonify({'error': 'Project name cannot be empty.'}), 400

		try:
			url_id = validate_url_id(data.get('url_id', project['url_id']))
		except ValueError as err:
			return jsonify({'error': str(err)}), 400

		for other_id, other in VAULT_STATE['projects'].items():
			if other_id != project_id and other['url_id'] == url_id:
				return jsonify({'error': 'URL ID already in use.'}), 409

		access_mode = data.get('access_mode', project['access_mode'])
		if access_mode not in VALID_ACCESS_MODES:
			return jsonify({'error': 'Invalid access mode.'}), 400

		git_url = (data.get('git_url', project.get('git_url', '')) or '').strip()
		git_branch = (data.get('git_branch', project.get('git_branch', '')) or '').strip()
		git_mode = data.get('git_mode', project.get('git_mode', 'none'))
		if git_mode not in VALID_GIT_MODES:
			return jsonify({'error': 'Invalid Git mode.'}), 400
		if git_url and not GIT_URL_PATTERN.match(git_url):
			return jsonify({'error': 'Invalid Git URL.'}), 400
		if not git_url:
			git_mode = 'none'

		new_password = data.get('password', '')
		clear_password = bool(data.get('clear_password', False))
		regenerate_totp = bool(data.get('regenerate_totp', False))

		will_have_password = bool(new_password) or (bool(project.get('password_hash')) and not clear_password)
		if access_mode in {'password', 'password_totp'} and not will_have_password:
			return jsonify({'error': 'Password required for this mode.'}), 400
		if new_password and len(new_password) < 4:
			return jsonify({'error': 'Password must be at least 4 characters.'}), 400

		auth_changed = access_mode != project['access_mode']
		project['name'] = name
		project['url_id'] = url_id
		project['access_mode'] = access_mode
		project['git_url'] = git_url
		project['git_branch'] = git_branch
		project['git_mode'] = git_mode

		if new_password:
			pw_salt, pw_hash = hash_secret_with_salt(new_password)
			project['password_salt'] = pw_salt
			project['password_hash'] = pw_hash
			auth_changed = True
		elif clear_password:
			project['password_salt'] = None
			project['password_hash'] = None
			auth_changed = True

		if access_mode in {'password_totp', 'totp_only'}:
			if regenerate_totp or not project.get('totp_secret'):
				project['totp_secret'] = pyotp.random_base32()
				auth_changed = True
		elif regenerate_totp:
			project['totp_secret'] = pyotp.random_base32()
			auth_changed = True

		if auth_changed:
			project['auth_version'] = secrets.token_hex(8)

		touch_project(project)
		save_vault_state()
		summary = serialize_project_summary(project)
		totp_payload = None
		if project.get('totp_secret'):
			uri = pyotp.TOTP(project['totp_secret']).provisioning_uri(name=url_id, issuer_name='SWeM')
			totp_payload = {'secret': project['totp_secret'], 'qr_svg': generate_qr_svg(uri)}
	return jsonify({'project': summary, 'totp': totp_payload})


@app.route('/_swem/api/projects/<project_id>/git-sync', methods=['POST'])
@require_admin_api
def api_git_sync(project_id):
	try:
		count = sync_project_from_git(project_id)
	except Exception as err:
		return jsonify({'error': str(err)}), 400
	with VAULT_LOCK:
		project = VAULT_STATE['projects'][project_id]
		return jsonify({'synced_files': count, 'project': serialize_project_summary(project)})


@app.route('/_swem/api/projects/<project_id>/totp', methods=['GET'])
@require_admin_api
def api_get_project_totp(project_id):
	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		if not project.get('totp_secret'):
			project['totp_secret'] = pyotp.random_base32()
			save_vault_state()
		uri = pyotp.TOTP(project['totp_secret']).provisioning_uri(name=project['url_id'], issuer_name='SWeM')
		return jsonify({'secret': project['totp_secret'], 'qr_svg': generate_qr_svg(uri)})


@app.route('/_swem/api/projects/<project_id>', methods=['DELETE'])
@require_admin_api
def api_delete_project(project_id):
	with VAULT_LOCK:
		project = VAULT_STATE['projects'].pop(project_id, None)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		for entry in project.get('entries', {}).values():
			if entry.get('blob_id'):
				delete_encrypted_blob(entry['blob_id'])
		log_path = LOGS_DIR / f'{project_id}.enc'
		try:
			log_path.unlink(missing_ok=True)
		except OSError:
			pass
		save_vault_state()
	return jsonify({'deleted': True})


@app.route('/_swem/api/projects/<project_id>/tree', methods=['GET'])
@require_admin_api
def api_project_tree(project_id):
	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		items = []
		for path_str, meta in project.get('entries', {}).items():
			items.append({
				'path': path_str,
				'name': posixpath.basename(path_str),
				'type': meta['type'],
				'editable': meta['type'] == 'file' and is_text_editable(path_str),
			})
		items.sort(key=lambda i: (0 if i['type'] == 'folder' else 1, i['path'].lower()))
		return jsonify({'items': items})


@app.route('/_swem/api/projects/<project_id>/entries', methods=['GET'])
@require_admin_api
def api_list_entries(project_id):
	try:
		current_dir = normalize_rel_path(request.args.get('path', ''))
	except ValueError as err:
		return jsonify({'error': str(err)}), 400

	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entries = project.get('entries', {})
		if current_dir and (current_dir not in entries or entries[current_dir]['type'] != 'folder'):
			return jsonify({'error': 'Folder not found.'}), 404

		items = []
		for path_str, meta in entries.items():
			parent = posixpath.dirname(path_str)
			if parent == current_dir:
				items.append({
					'name': posixpath.basename(path_str),
					'path': path_str,
					'type': meta['type'],
					'size': meta.get('size', 0),
					'mime': meta.get('mime', ''),
					'updated_at': meta.get('updated_at', ''),
					'editable': meta['type'] == 'file' and is_text_editable(path_str),
					'previewable': meta['type'] == 'file' and is_image_path(path_str),
				})
		items.sort(key=lambda item: (0 if item['type'] == 'folder' else 1, item['name'].lower()))

		breadcrumbs = [{'name': '/', 'path': ''}]
		if current_dir:
			acc = []
			for part in current_dir.split('/'):
				acc.append(part)
				breadcrumbs.append({'name': part, 'path': '/'.join(acc)})

		return jsonify({
			'current_dir': current_dir,
			'breadcrumbs': breadcrumbs,
			'items': items,
			'project': serialize_project_summary(project),
		})


@app.route('/_swem/api/projects/<project_id>/folder', methods=['POST'])
@require_admin_api
def api_create_folder(project_id):
	data = request.get_json(silent=True) or {}
	try:
		parent = normalize_rel_path(data.get('parent', ''))
		name = validate_entry_name(data.get('name', ''))
		full_path = posixpath.join(parent, name) if parent else name
	except ValueError as err:
		return jsonify({'error': str(err)}), 400

	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entries = project['entries']
		if full_path in entries:
			return jsonify({'error': 'Already exists.'}), 409
		try:
			ensure_parent_folders(entries, full_path)
		except ValueError as err:
			return jsonify({'error': str(err)}), 409
		now = utc_now_iso()
		entries[full_path] = {
			'type': 'folder',
			'blob_id': None,
			'size': 0,
			'mime': 'inode/directory',
			'created_at': now,
			'updated_at': now,
		}
		touch_project(project)
		save_vault_state()
	return jsonify({'path': full_path}), 201


@app.route('/_swem/api/projects/<project_id>/file', methods=['GET'])
@require_admin_api
def api_get_file(project_id):
	try:
		rel_path = normalize_rel_path(request.args.get('path', ''))
	except ValueError as err:
		return jsonify({'error': str(err)}), 400
	download = request.args.get('download') == '1'
	raw_mode = request.args.get('raw') == '1'

	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entry = project['entries'].get(rel_path)
		if not entry or entry['type'] != 'file':
			return jsonify({'error': 'File not found.'}), 404
		content = read_encrypted_blob(project_id, entry['blob_id'])
		mime = entry.get('mime') or mimetypes.guess_type(rel_path)[0] or 'application/octet-stream'

	if download or raw_mode:
		resp = Response(content, mimetype=mime)
		if download:
			filename = posixpath.basename(rel_path)
			resp.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
		return resp

	try:
		text_content = content.decode('utf-8')
	except UnicodeDecodeError:
		return jsonify({'error': 'Binary file cannot be edited.'}), 415

	return jsonify({
		'path': rel_path,
		'name': posixpath.basename(rel_path),
		'content': text_content,
		'size': len(content),
	})


@app.route('/_swem/api/projects/<project_id>/file', methods=['POST'])
@require_admin_api
def api_save_file(project_id):
	data = request.get_json(silent=True) or {}
	try:
		if 'path' in data and data['path']:
			rel_path = normalize_rel_path(data['path'])
		else:
			parent = normalize_rel_path(data.get('parent', ''))
			name = validate_entry_name(data.get('name', ''))
			rel_path = posixpath.join(parent, name) if parent else name
	except ValueError as err:
		return jsonify({'error': str(err)}), 400

	if not rel_path:
		return jsonify({'error': 'Filename required.'}), 400

	content_str = data.get('content', '')
	create_only = bool(data.get('create_only', False))
	content_bytes = content_str.encode('utf-8')

	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entries = project['entries']
		existing = entries.get(rel_path)
		if existing and existing['type'] == 'folder':
			return jsonify({'error': 'A folder exists at this path.'}), 409
		if create_only and existing:
			return jsonify({'error': 'File already exists.'}), 409
		try:
			ensure_parent_folders(entries, rel_path)
		except ValueError as err:
			return jsonify({'error': str(err)}), 409

		now = utc_now_iso()
		old_blob = existing['blob_id'] if existing else None
		new_blob_id = uuid.uuid4().hex
		write_encrypted_blob(project_id, new_blob_id, content_bytes)
		mime = mimetypes.guess_type(rel_path)[0] or 'text/plain'
		entries[rel_path] = {
			'type': 'file',
			'blob_id': new_blob_id,
			'size': len(content_bytes),
			'mime': mime,
			'created_at': existing['created_at'] if existing else now,
			'updated_at': now,
		}
		touch_project(project)
		save_vault_state()
		if old_blob:
			delete_encrypted_blob(old_blob)
	return jsonify({'path': rel_path, 'size': len(content_bytes)})


@app.route('/_swem/api/projects/<project_id>/upload', methods=['POST'])
@require_admin_api
def api_upload_files(project_id):
	try:
		parent = normalize_rel_path(request.form.get('parent', ''))
	except ValueError as err:
		return jsonify({'error': str(err)}), 400

	uploaded_files = request.files.getlist('files')
	relative_paths = request.form.getlist('relative_paths')
	if not uploaded_files:
		return jsonify({'error': 'No files selected.'}), 400

	saved_paths = []
	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entries = project['entries']
		now = utc_now_iso()

		for idx, storage in enumerate(uploaded_files):
			raw_name = relative_paths[idx] if idx < len(relative_paths) and relative_paths[idx] else storage.filename
			if not raw_name:
				continue
			try:
				cleaned_rel = normalize_rel_path(raw_name)
			except ValueError:
				continue
			if not cleaned_rel:
				continue
			target_path = posixpath.join(parent, cleaned_rel) if parent else cleaned_rel
			if target_path in entries and entries[target_path]['type'] == 'folder':
				continue
			try:
				ensure_parent_folders(entries, target_path)
			except ValueError:
				continue
			data_bytes = storage.read()
			old_blob = entries[target_path]['blob_id'] if target_path in entries else None
			new_blob_id = uuid.uuid4().hex
			write_encrypted_blob(project_id, new_blob_id, data_bytes)
			mime = mimetypes.guess_type(target_path)[0] or 'application/octet-stream'
			entries[target_path] = {
				'type': 'file',
				'blob_id': new_blob_id,
				'size': len(data_bytes),
				'mime': mime,
				'created_at': entries[target_path]['created_at'] if target_path in entries else now,
				'updated_at': now,
			}
			if old_blob:
				delete_encrypted_blob(old_blob)
			saved_paths.append(target_path)

		touch_project(project)
		save_vault_state()

	return jsonify({'uploaded': saved_paths, 'count': len(saved_paths)})


@app.route('/_swem/api/projects/<project_id>/rename', methods=['POST'])
@require_admin_api
def api_rename_entry(project_id):
	data = request.get_json(silent=True) or {}
	try:
		old_path = normalize_rel_path(data.get('path', ''))
		new_name = validate_entry_name(data.get('new_name', ''))
	except ValueError as err:
		return jsonify({'error': str(err)}), 400

	if not old_path:
		return jsonify({'error': 'Path required.'}), 400

	parent = posixpath.dirname(old_path)
	new_path = posixpath.join(parent, new_name) if parent else new_name
	if new_path == old_path:
		return jsonify({'path': new_path})

	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entries = project['entries']
		if old_path not in entries:
			return jsonify({'error': 'Entry not found.'}), 404
		if new_path in entries:
			return jsonify({'error': 'Target name already exists.'}), 409

		now = utc_now_iso()
		prefix = old_path + '/'
		affected = [k for k in entries.keys() if k == old_path or k.startswith(prefix)]
		for key in affected:
			item = entries.pop(key)
			target_key = new_path if key == old_path else new_path + '/' + key[len(prefix):]
			item['updated_at'] = now
			if item['type'] == 'file':
				item['mime'] = mimetypes.guess_type(target_key)[0] or item['mime']
			entries[target_key] = item

		touch_project(project)
		save_vault_state()
	return jsonify({'path': new_path})


@app.route('/_swem/api/projects/<project_id>/duplicate', methods=['POST'])
@require_admin_api
def api_duplicate_entries(project_id):
	data = request.get_json(silent=True) or {}
	raw_paths = data.get('paths', [])
	if not raw_paths:
		return jsonify({'error': 'No items selected.'}), 400

	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entries = project['entries']
		now = utc_now_iso()
		created = []

		for raw in raw_paths:
			try:
				src_path = normalize_rel_path(raw)
			except ValueError:
				continue
			if src_path not in entries:
				continue
			dest_root = make_unique_path(entries, src_path)
			prefix = src_path + '/'
			affected = [k for k in list(entries.keys()) if k == src_path or k.startswith(prefix)]
			for key in affected:
				src_item = entries[key]
				target_key = dest_root if key == src_path else dest_root + '/' + key[len(prefix):]
				new_blob = None
				if src_item['type'] == 'file':
					content = read_encrypted_blob(project_id, src_item['blob_id'])
					new_blob = uuid.uuid4().hex
					write_encrypted_blob(project_id, new_blob, content)
				entries[target_key] = {
					'type': src_item['type'],
					'blob_id': new_blob,
					'size': src_item['size'],
					'mime': src_item['mime'],
					'created_at': now,
					'updated_at': now,
				}
			created.append(dest_root)

		touch_project(project)
		save_vault_state()
	return jsonify({'created': created})


@app.route('/_swem/api/projects/<project_id>/paste', methods=['POST'])
@require_admin_api
def api_paste_entries(project_id):
	data = request.get_json(silent=True) or {}
	mode = data.get('mode', 'copy')
	if mode not in {'copy', 'cut'}:
		return jsonify({'error': 'Invalid mode.'}), 400
	source_project_id = data.get('source_project_id', project_id)
	source_paths = data.get('source_paths', [])
	try:
		target_dir = normalize_rel_path(data.get('target_dir', ''))
	except ValueError as err:
		return jsonify({'error': str(err)}), 400

	if not source_paths:
		return jsonify({'error': 'Clipboard is empty.'}), 400

	with VAULT_LOCK:
		src_project = VAULT_STATE['projects'].get(source_project_id)
		dst_project = VAULT_STATE['projects'].get(project_id)
		if not src_project or not dst_project:
			return jsonify({'error': 'Project not found.'}), 404
		src_entries = src_project['entries']
		dst_entries = dst_project['entries']
		if target_dir and (target_dir not in dst_entries or dst_entries[target_dir]['type'] != 'folder'):
			return jsonify({'error': 'Target folder not found.'}), 404

		now = utc_now_iso()
		pasted = []
		blobs_to_delete = []

		cleaned_sources = []
		for raw in source_paths:
			try:
				p = normalize_rel_path(raw)
				if p in src_entries:
					cleaned_sources.append(p)
			except ValueError:
				continue

		cleaned_sources.sort(key=len)
		filtered_sources = []
		for p in cleaned_sources:
			if not any(p.startswith(existing + '/') for existing in filtered_sources):
				filtered_sources.append(p)

		for src_path in filtered_sources:
			if source_project_id == project_id and mode == 'cut':
				if target_dir == src_path or target_dir.startswith(src_path + '/'):
					return jsonify({'error': 'Cannot move folder into itself.'}), 400

			base_name = posixpath.basename(src_path)
			desired_dest = posixpath.join(target_dir, base_name) if target_dir else base_name
			if source_project_id == project_id and mode == 'cut' and desired_dest == src_path:
				continue

			dest_root = make_unique_path(dst_entries, desired_dest)
			prefix = src_path + '/'
			affected = [k for k in list(src_entries.keys()) if k == src_path or k.startswith(prefix)]

			for key in affected:
				src_item = src_entries[key]
				target_key = dest_root if key == src_path else dest_root + '/' + key[len(prefix):]
				if mode == 'cut' and source_project_id == project_id:
					new_blob = src_item['blob_id']
				elif src_item['type'] == 'file':
					content = read_encrypted_blob(source_project_id, src_item['blob_id'])
					new_blob = uuid.uuid4().hex
					write_encrypted_blob(project_id, new_blob, content)
					if mode == 'cut':
						blobs_to_delete.append(src_item['blob_id'])
				else:
					new_blob = None

				dst_entries[target_key] = {
					'type': src_item['type'],
					'blob_id': new_blob,
					'size': src_item['size'],
					'mime': src_item['mime'],
					'created_at': src_item['created_at'] if mode == 'cut' else now,
					'updated_at': now,
				}

			if mode == 'cut':
				for key in affected:
					src_entries.pop(key, None)

			pasted.append(dest_root)

		touch_project(dst_project)
		if source_project_id != project_id:
			touch_project(src_project)
		save_vault_state()
		for blob_id in blobs_to_delete:
			delete_encrypted_blob(blob_id)

	return jsonify({'pasted': pasted, 'count': len(pasted)})


@app.route('/_swem/api/projects/<project_id>/delete', methods=['POST'])
@require_admin_api
def api_delete_entries(project_id):
	data = request.get_json(silent=True) or {}
	raw_paths = data.get('paths', [])
	if not raw_paths:
		return jsonify({'error': 'No items selected.'}), 400

	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		entries = project['entries']
		blobs_to_delete = []
		removed_count = 0

		for raw in raw_paths:
			try:
				target = normalize_rel_path(raw)
			except ValueError:
				continue
			if target not in entries:
				continue
			prefix = target + '/'
			affected = [k for k in list(entries.keys()) if k == target or k.startswith(prefix)]
			for key in affected:
				item = entries.pop(key, None)
				if item:
					removed_count += 1
					if item.get('blob_id'):
						blobs_to_delete.append(item['blob_id'])

		touch_project(project)
		save_vault_state()
		for blob_id in blobs_to_delete:
			delete_encrypted_blob(blob_id)

	return jsonify({'removed': removed_count})


@app.route('/_swem/api/projects/<project_id>/logs', methods=['GET'])
@require_admin_api
def api_get_logs(project_id):
	with VAULT_LOCK:
		if project_id not in VAULT_STATE['projects']:
			return jsonify({'error': 'Project not found.'}), 404
		logs = read_project_logs(project_id)

	log_filter = request.args.get('filter', 'all')
	query = (request.args.get('q') or '').strip().lower()

	filtered = []
	for entry in reversed(logs):
		status = entry.get('status', 0)
		if log_filter == 'errors' and status < 400:
			continue
		if log_filter == 'auth' and status not in {401, 403}:
			continue
		if query:
			haystack = f"{entry.get('path', '')} {entry.get('ip', '')} {entry.get('detail', '')} {status}".lower()
			if query not in haystack:
				continue
		filtered.append(entry)

	return jsonify({'logs': filtered, 'total': len(logs)})


@app.route('/_swem/api/projects/<project_id>/logs', methods=['DELETE'])
@require_admin_api
def api_clear_logs(project_id):
	with VAULT_LOCK:
		if project_id not in VAULT_STATE['projects']:
			return jsonify({'error': 'Project not found.'}), 404
		write_project_logs(project_id, [])
	return jsonify({'cleared': True})


@app.route('/_swem/api/projects/<project_id>/logs/export', methods=['GET'])
@require_admin_api
def api_export_logs(project_id):
	with VAULT_LOCK:
		project = VAULT_STATE['projects'].get(project_id)
		if not project:
			return jsonify({'error': 'Project not found.'}), 404
		logs = read_project_logs(project_id)
		slug = project['url_id']
	payload = json.dumps(logs, ensure_ascii=False, indent=2).encode('utf-8')
	resp = Response(payload, mimetype='application/json')
	resp.headers['Content-Disposition'] = f'attachment; filename="{slug}-logs.json"'
	return resp


def find_project_by_slug(url_id):
	if not VAULT_STATE:
		return None
	for project in VAULT_STATE['projects'].values():
		if project['url_id'] == url_id:
			return project
	return None


@app.route('/_swem/auth/<url_id>', methods=['POST'])
def project_auth_submit(url_id):
	start_time = time.perf_counter()
	with VAULT_LOCK:
		if VAULT_KEY is None or VAULT_STATE is None:
			return render_error_response(503, 'Vault locked.')
		project = find_project_by_slug(url_id)
		if not project:
			return render_error_response(404, 'Not found.')
		project_id = project['id']
		project_name = project['name']
		mode = project['access_mode']
		auth_version = project['auth_version']
		pw_salt = project.get('password_salt')
		pw_hash = project.get('password_hash')
		totp_secret = project.get('totp_secret')

	next_path = request.form.get('next') or f'/{url_id}/'
	if not next_path.startswith(f'/{url_id}'):
		next_path = f'/{url_id}/'

	if not verify_csrf():
		return render_template(
			'project_auth.html',
			project_name=project_name,
			url_id=url_id,
			access_mode=mode,
			next_path=next_path,
			error='Invalid security token.',
		), 403

	rate_bucket = f'project_auth:{project_id}'
	if not check_rate_limit(rate_bucket):
		append_project_log(project_id, 429, 'POST', request.path, (time.perf_counter() - start_time) * 1000, 'Rate limit')
		return render_error_response(429, 'Too many attempts.', project)

	password = request.form.get('password', '')
	totp_code = request.form.get('totp_code', '')

	valid = True
	if mode in {'password', 'password_totp'}:
		if not pw_salt or not pw_hash or not verify_secret_with_salt(password, pw_salt, pw_hash):
			valid = False
	if valid and mode in {'password_totp', 'totp_only'}:
		if not totp_secret or not verify_totp_with_replay_guard(f'project:{project_id}', totp_secret, totp_code):
			valid = False

	if not valid:
		record_failed_attempt(rate_bucket)
		append_project_log(project_id, 401, 'POST', next_path, (time.perf_counter() - start_time) * 1000, 'Invalid credentials')
		return render_template(
			'project_auth.html',
			project_name=project_name,
			url_id=url_id,
			access_mode=mode,
			next_path=next_path,
			error='Access denied.',
		), 401

	clear_failed_attempts(rate_bucket)
	project_auth = dict(session.get('project_auth', {}))
	project_auth[project_id] = auth_version
	session['project_auth'] = project_auth
	append_project_log(project_id, 200, 'POST', next_path, (time.perf_counter() - start_time) * 1000, 'Authenticated')
	return redirect(next_path)


@app.route('/<url_id>', defaults={'subpath': ''}, methods=['GET', 'HEAD'])
@app.route('/<url_id>/', defaults={'subpath': ''}, methods=['GET', 'HEAD'])
@app.route('/<url_id>/<path:subpath>', methods=['GET', 'HEAD'])
def serve_static_project(url_id, subpath):
	if url_id.startswith('_swem'):
		return render_error_response(404, 'Not found.')
	start_time = time.perf_counter()
	with VAULT_LOCK:
		if VAULT_KEY is None or VAULT_STATE is None:
			return render_error_response(503, 'Vault locked.')
		project = find_project_by_slug(url_id)
		if not project:
			return render_error_response(404, 'Not found.')
		project_id = project['id']
		project_name = project['name']
		mode = project['access_mode']
		auth_version = project['auth_version']
		entries = project['entries']

		if mode == 'closed':
			append_project_log(project_id, 403, request.method, request.path, (time.perf_counter() - start_time) * 1000, 'Closed')
			return render_error_response(403, 'Project is closed.', project)

		if mode in {'password', 'password_totp', 'totp_only'}:
			visitor_tokens = session.get('project_auth', {})
			if visitor_tokens.get(project_id) != auth_version:
				append_project_log(project_id, 401, request.method, request.path, (time.perf_counter() - start_time) * 1000, 'Auth required')
				next_target = request.full_path if request.query_string else request.path
				return render_template(
					'project_auth.html',
					project_name=project_name,
					url_id=url_id,
					access_mode=mode,
					next_path=next_target,
					error=None,
				), 401

		if request.path == f'/{url_id}':
			qs = f'?{request.query_string.decode("utf-8", errors="ignore")}' if request.query_string else ''
			return redirect(f'/{url_id}/{qs}', code=302)

		try:
			clean_path = normalize_rel_path(subpath)
		except ValueError:
			append_project_log(project_id, 400, request.method, request.path, (time.perf_counter() - start_time) * 1000, 'Invalid path')
			return render_error_response(400, 'Invalid path.', project)

		if clean_path and clean_path in entries and entries[clean_path]['type'] == 'folder':
			if not request.path.endswith('/'):
				return redirect(request.path + '/', code=302)

		candidate_paths = []
		if not clean_path or request.path.endswith('/'):
			candidate_paths.append(posixpath.join(clean_path, 'index.html') if clean_path else 'index.html')
			candidate_paths.append(posixpath.join(clean_path, 'index.htm') if clean_path else 'index.htm')
		else:
			candidate_paths.append(clean_path)

		found_entry = None
		found_path = None
		for candidate in candidate_paths:
			entry = entries.get(candidate)
			if entry and entry['type'] == 'file':
				found_entry = entry
				found_path = candidate
				break

		if not found_entry:
			append_project_log(project_id, 404, request.method, request.path, (time.perf_counter() - start_time) * 1000, 'Not found')
			return render_error_response(404, 'Not found.', project)

		try:
			content = read_encrypted_blob(project_id, found_entry['blob_id'])
		except Exception:
			append_project_log(project_id, 500, request.method, request.path, (time.perf_counter() - start_time) * 1000, 'Decryption error')
			return render_error_response(500, 'Internal error.', project)

		mime = found_entry.get('mime') or mimetypes.guess_type(found_path)[0] or 'application/octet-stream'
		append_project_log(project_id, 200, request.method, request.path, (time.perf_counter() - start_time) * 1000, found_path)

	resp = Response(content if request.method == 'GET' else b'', status=200, mimetype=mime)
	resp.headers['Content-Length'] = str(len(content))
	resp.headers['Cache-Control'] = 'public, max-age=60' if mode == 'open' else 'no-store'
	return resp


if __name__ == '__main__':
	host = os.environ.get('SWEM_HOST', '127.0.0.1')
	port = int(os.environ.get('SWEM_PORT', '5000'))
	app.run(host=host, port=port, debug=False)