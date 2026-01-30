# JWT Inspector (Microsoft Entra ID OIDC + PKCE) 🔧

A minimal Flask app that demonstrates authenticating with Microsoft Entra ID (Azure AD) using OpenID Connect (OIDC) + PKCE, then displays decoded JWT claims, checks for optional claims (email, groups, UPN), and includes diagnostics for common SSO issues like login loops and CORS.

## Features ✅
- OIDC Authorization Code flow with **PKCE**
- Token inspection (ID token and access token) with decoded claims
- Optional claim checks: **email**, **groups**, **upn**
- Signature verification using the provider's JWKS when possible
- Diagnostics endpoint to help troubleshoot discovery, JWKS, redirect URI and cookie issues
- Clear error handling for common problems (state mismatch, token exchange failures, login loops)

---

## Quick setup (local) 💡
1. Copy `.env.example` to `.env` and fill `CLIENT_ID` (and `CLIENT_SECRET` if your app uses it).
2. Ensure your app registration in Microsoft Entra ID has a **Redirect URI** set to `http://localhost:5000/callback` (or your custom host).
3. Install dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

4. Run the app:

   ```bash
   python app.py
   ```

5. Open `http://localhost:5000` and click **Login**.

---

## Token inspection 🔍
- After login, visit **Inspect Tokens** to view decoded ID token and access token claims (displayed without verification).
- The app will also attempt to verify signatures using the provider's JWKS and display verification results.
- Checks for the presence of **email**, **groups**, and **upn** claims and highlights whether they are present.

---

## Diagnostics & Troubleshooting 🛠️
Visit `/diag` to run automated checks:
- OpenID Connect discovery (fetch `.well-known/openid-configuration`)
- JWKS fetch and key count
- Redirect URI guidance
- Session cookie test to detect SameSite/secure cookie issues

Common problems and tips:
- Login loop / state mismatch: ensure cookies are being set and the application's redirect URI matches the registration.
- CORS (when using API calls from a browser client): public web flows use redirects, but cross-origin XHRs need proper CORS configuration in your API.
- Token verification failures: ensure `CLIENT_ID` is correct and the OIDC issuer matches the token's `iss`.

---

## Security notes ⚠️
- For local development `SESSION_COOKIE_SECURE` can be `False`. In production, use HTTPS and set `SESSION_COOKIE_SECURE=True` and a strong `SESSION_SECRET`.
- The app displays token content for debugging — do not deploy this verbatim to production or expose tokens to untrusted users.

---

If you'd like, I can add unit tests, Dockerfile, or a small JS client demo to show CORS issues. Let me know which you'd prefer next.

