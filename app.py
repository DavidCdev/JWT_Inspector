#!/usr/bin/env python3
import os
import json
import time
import base64
import hashlib
import secrets
from urllib.parse import urlencode

import requests
import jwt
from jwt import PyJWKClient
from dotenv import load_dotenv
from flask import Flask, session, redirect, url_for, request, render_template

load_dotenv()

app = Flask(__name__, static_folder='static', template_folder='templates')
app.secret_key = os.environ.get('SESSION_SECRET') or secrets.token_urlsafe(16)
app.config.update(
    SESSION_COOKIE_SAMESITE=os.environ.get('SESSION_COOKIE_SAMESITE', 'Lax'),
    SESSION_COOKIE_SECURE=(os.environ.get('SESSION_COOKIE_SECURE', 'False').lower() == 'true'),
)

CLIENT_ID = os.environ.get('CLIENT_ID')
CLIENT_SECRET = os.environ.get('CLIENT_SECRET')
TENANT = os.environ.get('ENTRA_TENANT', 'common')
REDIRECT_URI = os.environ.get('REDIRECT_URI', 'http://localhost:5000/callback')
SCOPES = os.environ.get('SCOPES', 'openid profile email offline_access').split()

DISCOVERY_URL = f"https://login.microsoftonline.com/{TENANT}/v2.0/.well-known/openid-configuration"
_discovery_cache = None


def get_discovery():
    global _discovery_cache
    if _discovery_cache is None:
        r = requests.get(DISCOVERY_URL, timeout=5)
        r.raise_for_status()
        _discovery_cache = r.json()
    return _discovery_cache


def generate_pkce_pair():
    # RFC7636 S256
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode('ascii')
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode('ascii')
    return verifier, challenge


@app.route('/')
def index():
    user = session.get('user')
    return render_template('index.html', user=user)


@app.route('/login')
def login():
    if not CLIENT_ID:
        return render_template('error.html', error='CLIENT_ID not configured')
    discovery = get_discovery()
    verifier, challenge = generate_pkce_pair()
    state = secrets.token_urlsafe(16)
    session['pkce_verifier'] = verifier
    session['state'] = state
    params = {
        'client_id': CLIENT_ID,
        'response_type': 'code',
        'redirect_uri': REDIRECT_URI,
        'response_mode': 'query',
        'scope': ' '.join(SCOPES),
        'state': state,
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
    }
    auth_url = discovery['authorization_endpoint'] + '?' + urlencode(params)
    return redirect(auth_url)


@app.route('/callback')
def callback():
    error = request.args.get('error')
    if error:
        err_desc = request.args.get('error_description')
        return render_template('error.html', error=f'Auth error: {error} - {err_desc}')

    state = request.args.get('state')
    if not state or state != session.get('state'):
        return render_template('error.html', error='Invalid state parameter (possible CSRF or login loop).')

    code = request.args.get('code')
    if not code:
        return render_template('error.html', error='No authorization code in callback (possible login loop).')

    discovery = get_discovery()
    token_url = discovery['token_endpoint']
    data = {
        'client_id': CLIENT_ID,
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': REDIRECT_URI,
        'code_verifier': session.get('pkce_verifier'),
    }
    if CLIENT_SECRET:
        data['client_secret'] = CLIENT_SECRET

    try:
        r = requests.post(token_url, data=data, timeout=10)
        r.raise_for_status()
        token_resp = r.json()
    except Exception as e:
        return render_template('error.html', error=f'Token exchange failed: {e}')

    session['token'] = token_resp
    session['user'] = {}
    id_token = token_resp.get('id_token')
    if id_token:
        try:
            claims = jwt.decode(id_token, options={'verify_signature': False})
            session['user'] = claims
        except Exception as e:
            session['user'] = {'_decode_error': str(e)}

    return redirect(url_for('inspect_tokens'))


@app.route('/inspect')
def inspect_tokens():
    token = session.get('token')
    if not token:
        return redirect(url_for('index'))

    id_token = token.get('id_token')
    access_token = token.get('access_token')
    decoded = {}
    verify_results = {}

    for label, t in [('id_token', id_token), ('access_token', access_token)]:
        if not t:
            decoded[label] = None
            verify_results[label] = {'verified': False, 'message': 'no token'}
            continue
        try:
            decoded[label] = jwt.decode(t, options={'verify_signature': False})
        except Exception as e:
            decoded[label] = {'_decode_error': str(e)}

        # Attempt signature verification using JWKS
        try:
            jwks_uri = get_discovery().get('jwks_uri')
            if jwks_uri:
                jwk_client = PyJWKClient(jwks_uri)
                signing_key = jwk_client.get_signing_key_from_jwt(t)
                verified_claims = jwt.decode(
                    t,
                    signing_key.key,
                    algorithms=[signing_key.algorithm],
                    audience=CLIENT_ID,
                    issuer=get_discovery().get('issuer'),
                )
                verify_results[label] = {'verified': True, 'message': 'signature verified', 'claims': verified_claims}
        except Exception as e:
            verify_results[label] = {'verified': False, 'message': str(e)}

    claims = decoded.get('id_token') or {}
    optional = {
        'email': claims.get('email') or claims.get('preferred_username'),
        'groups': claims.get('groups'),
        'upn': claims.get('upn') or claims.get('unique_name'),
    }

    return render_template('inspect.html', token=token, decoded=decoded, verify=verify_results, optional=optional)


@app.route('/diag')
def diag():
    results = []
    try:
        disc = get_discovery()
        results.append(('Discovery', True, 'OpenID configuration fetched'))
    except Exception as e:
        results.append(('Discovery', False, f'Failed to fetch discovery: {e}'))
        return render_template('diagnostics.html', results=results)

    try:
        jwks = requests.get(disc['jwks_uri'], timeout=5).json()
        results.append(('JWKS', True, f"JWKS keys: {len(jwks.get('keys', []))}"))
    except Exception as e:
        results.append(('JWKS', False, f'Failed to fetch JWKS: {e}'))

    results.append(('Redirect URI', True, f'Server redirect URI: {REDIRECT_URI}. Ensure it matches the app registration.'))

    cookie_test = session.get('cookie_test_value')
    if not cookie_test:
        session['cookie_test_value'] = 'present'
        results.append(('Session Cookie', True, 'Test cookie set; reload /diag to confirm browser sends it.'))
    else:
        results.append(('Session Cookie', True, 'Session cookie present.'))

    return render_template('diagnostics.html', results=results)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


@app.errorhandler(Exception)
def handle_ex(e):
    return render_template('error.html', error=str(e)), 500


if __name__ == '__main__':
    app.run(debug=True, port=int(os.environ.get('PORT', 5000)))

