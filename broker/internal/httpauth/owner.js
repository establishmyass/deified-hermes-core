const element = id => document.getElementById(id);
const decode = value => Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer)))
  .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

async function assertion(challenge) {
  const key = await navigator.credentials.get({publicKey: {
    challenge: decode(challenge.challenge),
    rpId: challenge.rpId,
    allowCredentials: [{type: 'public-key', id: decode(challenge.credential_id)}],
    userVerification: 'required',
  }});
  const r = key.response;
  return {id: key.id, rawId: encode(key.rawId), type: key.type, response: {
    clientDataJSON: encode(r.clientDataJSON), authenticatorData: encode(r.authenticatorData),
    signature: encode(r.signature), userHandle: r.userHandle && encode(r.userHandle),
  }};
}

async function review() {
  const response = await fetch(location.pathname, {headers: {Accept: 'application/json'}});
  if (!response.ok) throw Error('Approval expired or unavailable.');
  const challenge = await response.json();
  // Show formatting controls explicitly so they cannot reorder or hide arguments.
  const visible = char => char.split('').map(u => '\\u' + u.charCodeAt(0).toString(16).padStart(4, '0')).join('');
  element('action').textContent = JSON.stringify(JSON.parse(challenge.summary), null, 2)
    .replace(/[\p{Cf}\u007f-\u009f\u2028\u2029]/gu, visible);
  element('details').textContent = `SHA-256 ${challenge.action_hash} · Expires ${challenge.expires_at}`;

  async function approve(usePasskey) {
    element('passkey').disabled = element('totp').disabled = true;
    const {approval_id, action_hash, session_binding} = challenge;
    const body = {approval_id, action_hash, session_binding};
    try {
      if (usePasskey) {
        body.assertion = await assertion(challenge);
      } else {
        body.totp = element('code').value;
        element('code').value = '';
      }
      const result = await fetch('/broker-auth/approve', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
      });
      if (result.status === 429) throw Error('Too many attempts. Try again in 15 minutes.');
      if (!result.ok) throw Error('Approval failed or expired.');
      element('status').textContent = 'Approved.';
    } catch (error) {
      element('status').textContent = error.message;
      element('passkey').disabled = element('totp').disabled = false;
    }
  }
  element('passkey').hidden = !challenge.credential_id;
  element('passkey').onclick = () => approve(true);
  element('totp').disabled = false;
  element('totp').onclick = () => approve(false);
}

review().catch(error => { element('status').textContent = error.message; });
