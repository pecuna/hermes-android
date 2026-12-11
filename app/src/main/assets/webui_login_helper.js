(function() {
  if (window.__hermesLoginHandled) return;
  window.__hermesLoginHandled = true;
  var pw = __HERMES_PW__;
  function report(ok, value) {
    try {
      if (window.HermesWebUiLoginBridge) {
        HermesWebUiLoginBridge.postMessage(JSON.stringify({ type: ok ? "success" : "failure", password: value || "" }));
      }
    } catch (e) {}
  }
  document.addEventListener("submit", function(e) {
    var form = e.target && e.target.id === "login-form" ? e.target : document.getElementById("login-form");
    if (!form) return;
    var input = document.getElementById("pw");
    if (!input || !input.value) return;
    e.preventDefault();
    e.stopPropagation();
    var value = input.value;
    var next = new URLSearchParams(location.search).get("next") || "./";
    if (!(next.charAt(0) === "/" && next.charAt(1) !== "/")) next = "./";
    fetch("api/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: value }), credentials: "include"
    }).then(function(res) {
      if (res.ok) { report(true, value); location.assign(next); }
      else { report(false, value); input.select(); }
    }, function() { report(false, value); });
  }, true);
  if (pw) {
    var input = document.getElementById("pw");
    if (input) {
      input.value = pw;
      var btn = document.querySelector("#login-form button[type=submit]");
      if (btn) btn.click();
    }
  }
})();
