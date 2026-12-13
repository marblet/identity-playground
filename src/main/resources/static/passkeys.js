"use strict";
(() => {
    const root = document.querySelector("[data-passkey-mode]");
    if (!root) return;
    const register = root.dataset.passkeyMode === "register";
    const action = document.getElementById("passkey-action");
    const message = document.getElementById("passkey-message");
    const csrf = root.querySelector('[name="csrf"]').value;
    const prefix = register ? "/passkeys/register" : "/signin/passkeys";
    const decode = value => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
    const encode = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

    async function post(path, body) {
        const response = await fetch(path, {
            method: "POST", credentials: "same-origin",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
            body: JSON.stringify(body),
        });
        if (response.status === 401) { window.location.assign("/signin"); throw new Error("ログインし直してください"); }
        if (!response.ok) {
            const body = await response.json().catch(() => ({}));
            throw new Error(body.error || "処理に失敗しました。画面を再読み込みしてください");
        }
        return response.json();
    }
    function serialize(credential) {
        const response = credential.response;
        const result = { id: credential.id, type: credential.type, clientExtensionResults: credential.getClientExtensionResults(), response: { clientDataJSON: encode(response.clientDataJSON) } };
        if (credential.authenticatorAttachment) result.authenticatorAttachment = credential.authenticatorAttachment;
        if (register) {
            result.response.attestationObject = encode(response.attestationObject);
            result.response.transports = response.getTransports ? response.getTransports() : [];
        } else {
            result.response.authenticatorData = encode(response.authenticatorData);
            result.response.signature = encode(response.signature);
            result.response.userHandle = response.userHandle ? encode(response.userHandle) : null;
        }
        return result;
    }
    if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) {
        action.disabled = true;
        message.textContent = "この環境ではパスキーを利用できません。HTTPSまたはlocalhostで対応ブラウザを使用してください";
        return;
    }
    action.addEventListener("click", async () => {
        action.disabled = true;
        message.textContent = "";
        try {
            const offered = await post(prefix + "/options", {});
            const options = offered.publicKey;
            options.challenge = decode(options.challenge);
            if (register) {
                options.user.id = decode(options.user.id);
                options.excludeCredentials = (options.excludeCredentials || []).map(c => ({ ...c, id: decode(c.id) }));
            } else {
                options.allowCredentials = (options.allowCredentials || []).map(c => ({ ...c, id: decode(c.id) }));
            }
            const credential = register ? await navigator.credentials.create({ publicKey: options }) : await navigator.credentials.get({ publicKey: options });
            if (!credential) throw new Error("パスキーの操作が完了しませんでした");
            const result = await post(prefix + "/verify", { requestId: offered.requestId, credential: serialize(credential) });
            window.location.assign(result.redirectTo);
        } catch (error) {
            message.textContent = error.name === "NotAllowedError" ? "操作がキャンセルされたか、時間切れです。もう一度お試しください" : error.message;
        } finally {
            action.disabled = false;
        }
    });
})();
