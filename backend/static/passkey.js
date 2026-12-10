// 패스키 등록·로그인, 「내 계정」 패스키 줄의 이름 바꾸기·지우기 확인과 초점 이동. 패스키 단추와 추가 양식은
// 처음에 hidden이고 PublicKeyCredential이 있을 때만 여기서 드러낸다.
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
      // 세션이 끝나 있으면 서버가 로그인 화면으로 보낸다(302). fetch 가 따라가 받은 HTML 은 JSON 이 아니니,
      // 그 자리(response.url)로 화면째 옮겨 간다.
      if (response.redirected) return { ok: false, data: {}, moved: response.url };
      return response.json().catch(function () { return {}; }).then(function (data) {
        return { ok: response.ok, data: data };
      });
    });
  }

  // 응답이 다른 화면으로 가라고 하면 그리로 가고 true.
  function followed(result) {
    var target = result.moved || (result.data && result.data.redirect);
    if (!target) return false;
    window.location.assign(target);
    return true;
  }

  function show(root, message) {
    var box = root.querySelector("[data-passkey-error]");
    if (!box) return;
    box.textContent = message;
    var wrap = root.querySelector("[data-passkey-alert]") || box;
    wrap.hidden = !message;
  }

  // 이름 칸의 오류(「이름을 입력하세요.」)를 칸 아래에 보이고/지운다.
  function nameError(field, message) {
    var input = field.querySelector("[data-name-input]");
    var box = field.querySelector("[data-name-error]");
    box.textContent = message;
    box.hidden = !message;
    field.classList.toggle("sc-field--error", !!message);
    if (message) {
      input.setAttribute("aria-invalid", "true");
      input.setAttribute("aria-describedby", box.id);
    } else {
      input.removeAttribute("aria-invalid");
      input.removeAttribute("aria-describedby");
    }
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
    var form = root.querySelector("[data-passkey-form]");
    var field = form && form.querySelector("[data-name-field]");
    function go() {
      if (button.disabled) return;
      button.disabled = true;
      show(root, "");
      if (field) nameError(field, "");
      run(root).catch(function (error) {
        if (error && error.field === "name" && field) {
          nameError(field, error.message);
          field.querySelector("[data-name-input]").focus();
        } else {
          show(root, error && error.fromServer ? error.message : root.dataset.failed);
        }
      }).then(function () { button.disabled = false; });
    }
    if (form) {
      form.addEventListener("submit", function (event) { event.preventDefault(); go(); });
    } else {
      button.addEventListener("click", go);
    }
  }

  function fail(root, data) {
    var error = new Error((data && data.error) || root.dataset.failed);
    error.fromServer = true;
    error.field = data && data.field;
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
      if (followed(done)) return;
      if (!done.ok) throw fail(root, done.data);
    });
  }

  function register(root) {
    var csrf = root.dataset.csrf;
    var name = root.querySelector("[data-passkey-form] [data-name-input]").value;
    if (!name.trim()) {
      var empty = new Error(root.dataset.nameEmpty);
      empty.field = "name";
      return Promise.reject(empty);
    }
    return post(root.dataset.optionsUrl, csrf, { name: name }).then(function (started) {
      if (followed(started)) return null;
      if (!started.ok) throw fail(root, started.data);
      return navigator.credentials.create({ publicKey: decodeCreation(started.data) }).then(function (credential) {
        return post(root.dataset.verifyUrl, csrf, { credential: encodeCreated(credential) });
      }).then(function (done) {
        if (followed(done)) return null;
        if (!done.ok) throw fail(root, done.data);
        return null;
      });
    });
  }

  // 「내 계정」 패스키 줄: 이름 바꾸기 → 입력칸, 지우기 → 「취소」, 취소 → 연 단추, 저장 → 새로 열린 쪽에서
  // 그 줄 「이름 바꾸기」(서버가 data-focus-passkey 로 알린다). 이 줄들은 패스키를 못 쓰는 브라우저에서도 그대로다.
  function setupRow(row) {
    var actions = row.querySelector("[data-passkey-actions]");
    var renameButton = row.querySelector("[data-passkey-rename]");
    var deleteButton = row.querySelector("[data-passkey-delete]");
    var renameForm = row.querySelector("[data-passkey-rename-form]");
    var confirmBox = row.querySelector("[data-passkey-confirm]");
    var field = renameForm.querySelector("[data-name-field]");
    var input = renameForm.querySelector("[data-name-input]");

    function open(panel, opener, target) {
      actions.hidden = true;
      panel.hidden = false;
      panel.openedBy = opener;
      target.focus();
    }
    function close(panel) {
      panel.hidden = true;
      actions.hidden = false;
      (panel.openedBy || renameButton).focus();
    }

    renameButton.addEventListener("click", function () {
      nameError(field, "");
      open(renameForm, renameButton, input);
      input.select();
    });
    deleteButton.addEventListener("click", function () {
      open(confirmBox, deleteButton, confirmBox.querySelector("[data-passkey-cancel]"));
    });
    renameForm.openedBy = renameButton;
    confirmBox.openedBy = deleteButton;
    renameForm.querySelector("[data-passkey-cancel]").addEventListener("click", function () {
      input.value = input.defaultValue;
      nameError(field, "");
      close(renameForm);
    });
    confirmBox.querySelector("[data-passkey-cancel]").addEventListener("click", function () {
      close(confirmBox);
    });
    renameForm.addEventListener("submit", function (event) {
      if (input.value.trim()) return;
      event.preventDefault();
      nameError(field, emptyText());
      input.focus();
    });
  }

  function emptyText() {
    var holder = document.querySelector("[data-passkey-register]");
    return holder ? holder.dataset.nameEmpty : "";
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-passkey]"), setupRow);
  var renamed = document.querySelector("[data-focus-passkey]");
  if (renamed) {
    var target = document.querySelector(
      '[data-passkey="' + renamed.getAttribute("data-focus-passkey") + '"] [data-passkey-rename]'
    );
    if (target) target.focus();
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-passkey-login]"), function (root) {
    setup(root, login);
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-passkey-register]"), function (root) {
    setup(root, register);
  });
})();
