// 패스키 등록·로그인. 단추와 입력은 처음에 hidden이고 PublicKeyCredential이 있을 때만 여기서 드러낸다.
(function () {
  var supported = typeof window.PublicKeyCredential === "function" && !!navigator.credentials;

  function toBuffer(value) {
    var base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    while (base64.length % 4) base64 += "=";
    var raw = atob(base64);
    var bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes.buffer;
  }

  function toBase64Url(buffer) {
    var bytes = new Uint8Array(buffer);
    var raw = "";
    for (var i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeCreation(options) {
    options.challenge = toBuffer(options.challenge);
    options.user.id = toBuffer(options.user.id);
    (options.excludeCredentials || []).forEach(function (c) { c.id = toBuffer(c.id); });
    return options;
  }

  function decodeRequest(options) {
    options.challenge = toBuffer(options.challenge);
    (options.allowCredentials || []).forEach(function (c) { c.id = toBuffer(c.id); });
    return options;
  }

  function encodeCreated(credential) {
    var response = credential.response;
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || null,
      response: {
        clientDataJSON: toBase64Url(response.clientDataJSON),
        attestationObject: toBase64Url(response.attestationObject),
        transports: typeof response.getTransports === "function" ? response.getTransports() : []
      }
    };
  }

  function encodeAsserted(credential) {
    var response = credential.response;
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || null,
      response: {
        clientDataJSON: toBase64Url(response.clientDataJSON),
        authenticatorData: toBase64Url(response.authenticatorData),
        signature: toBase64Url(response.signature),
        userHandle: response.userHandle ? toBase64Url(response.userHandle) : null
      }
    };
  }

  function post(url, csrf, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
      body: JSON.stringify(body)
    }).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        return { ok: response.ok, data: data };
      });
    });
  }

  function show(root, message) {
    var box = root.querySelector("[data-passkey-error]");
    if (!box) return;
    box.textContent = message;
    var wrap = root.querySelector("[data-passkey-alert]") || box;
    wrap.hidden = !message;
  }

  function setup(root, run) {
    var ui = root.querySelectorAll("[data-passkey-ui]");
    var unsupported = root.querySelector("[data-passkey-unsupported]");
    if (!supported) {
      if (unsupported) unsupported.hidden = false;
      return;
    }
    Array.prototype.forEach.call(ui, function (el) { el.hidden = false; });
    var button = root.querySelector("[data-passkey-action]");
    button.addEventListener("click", function () {
      button.disabled = true;
      show(root, "");
      run(root).catch(function (error) {
        show(root, error && error.fromServer ? error.message : root.dataset.failed);
      }).then(function () { button.disabled = false; });
    });
  }

  function fail(root, data) {
    var error = new Error((data && data.error) || root.dataset.failed);
    error.fromServer = true;
    return error;
  }

  function login(root) {
    var csrf = root.dataset.csrf;
    return post(root.dataset.optionsUrl, csrf, {}).then(function (started) {
      if (!started.ok) throw fail(root, started.data);
      return navigator.credentials.get({ publicKey: decodeRequest(started.data) });
    }).then(function (credential) {
      return post(root.dataset.verifyUrl, csrf, {
        credential: encodeAsserted(credential),
        next: root.dataset.next || ""
      });
    }).then(function (done) {
      if (!done.ok) throw fail(root, done.data);
      window.location.assign(done.data.redirect);
    });
  }

  function register(root) {
    var csrf = root.dataset.csrf;
    var name = root.querySelector("[name=name]").value;
    return post(root.dataset.optionsUrl, csrf, { name: name }).then(function (started) {
      if (started.data && started.data.redirect) {
        window.location.assign(started.data.redirect);
        return null;
      }
      if (!started.ok) throw fail(root, started.data);
      return navigator.credentials.create({ publicKey: decodeCreation(started.data) }).then(function (credential) {
        return post(root.dataset.verifyUrl, csrf, { credential: encodeCreated(credential) });
      }).then(function (done) {
        if (!done.ok) throw fail(root, done.data);
        window.location.assign(done.data.redirect);
      });
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-passkey-login]"), function (root) {
    setup(root, login);
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-passkey-register]"), function (root) {
    setup(root, register);
  });
})();
