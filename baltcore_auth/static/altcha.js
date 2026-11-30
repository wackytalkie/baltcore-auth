/* baltcore-auth — ALTCHA-protocol proof-of-work widget (self-hosted, no third parties).
 * Loaded with <script src=".../altcha.js" defer> (CSP script-src 'self', no inline JS).
 *
 * Markup (rendered by templates/auth/_captcha.html):
 *   <div class="captcha" data-altcha data-challenge-url="..." data-text-idle/busy/done/error="..."
 *        role="checkbox" aria-checked="false" tabindex="0">
 *     <span class="cbox"></span><span class="ctext"></span><span class="cby"></span>
 *     <span data-altcha-status role="status" aria-live="polite"></span>
 *     <input type="hidden" name="altcha">
 *   </div>
 *
 * Flow: GET challenge (JSON {algorithm, challenge, salt, signature, maxnumber}) -> find number n in
 * 0..maxnumber with SHA-256(salt + n) == challenge (WebCrypto, in chunks, yielding to the UI) ->
 * hidden input = base64(JSON{algorithm, challenge, number, salt, signature}).
 * Starts on focus of any field of the form or on click / Space / Enter on the box. Submit is held
 * until solved; a submit pressed before that is replayed automatically once solved.
 */
(function () {
  "use strict";

  var CHUNK = 2000;          // digests per batch before yielding to the UI
  var EXPIRY_MARGIN = 15;    // seconds: re-solve before submitting if the challenge is about to expire

  function toHex(buf) {
    var bytes = new Uint8Array(buf), out = "";
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    return out;
  }

  function hexToBytes(hex) {
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function equalBytes(buf, target) {
    var a = new Uint8Array(buf);
    if (a.length !== target.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== target[i]) return false;
    return true;
  }

  function nextFrame() {
    return new Promise(function (resolve) { setTimeout(resolve, 0); });
  }

  function expiresOf(salt) {
    var m = /[?&]expires=(\d+)/.exec(salt || "");
    return m ? parseInt(m[1], 10) : null;
  }

  function validChallenge(c) {
    return c && c.algorithm === "SHA-256" && typeof c.challenge === "string" && /^[0-9a-f]{64}$/i.test(c.challenge) &&
      typeof c.salt === "string" && c.salt.length > 0 && typeof c.signature === "string" &&
      typeof c.maxnumber === "number" && c.maxnumber >= 0 && c.maxnumber <= 10000000;
  }

  async function solve(c, isCancelled) {
    var enc = new TextEncoder();
    var target = hexToBytes(c.challenge.toLowerCase());
    for (var start = 0; start <= c.maxnumber; start += CHUNK) {
      if (isCancelled()) return null;
      var end = Math.min(start + CHUNK - 1, c.maxnumber), jobs = [];
      for (var n = start; n <= end; n++) jobs.push(crypto.subtle.digest("SHA-256", enc.encode(c.salt + n)));
      var results = await Promise.all(jobs);
      for (var i = 0; i < results.length; i++) if (equalBytes(results[i], target)) return start + i;
      await nextFrame();
    }
    return null;
  }

  function Widget(box) {
    this.box = box;
    this.form = box.closest("form");
    this.input = box.querySelector('input[name="altcha"]');
    this.text = box.querySelector(".ctext");
    this.status = box.querySelector("[data-altcha-status]");
    this.url = box.getAttribute("data-challenge-url");
    this.state = "idle";
    this.run = 0;              // increments on every start/reset; stale runs stop themselves
    this.expires = null;
    this.pending = null;       // {submitter} when a submit is waiting for the solution
    this.bind();
    this.render();
  }

  Widget.prototype.textFor = function (state) {
    return this.box.getAttribute("data-text-" + state) || "";
  };

  Widget.prototype.render = function () {
    var s = this.state, box = this.box;
    box.classList.remove("idle", "busy", "done", "error");
    box.classList.add(s);
    box.setAttribute("aria-checked", s === "done" ? "true" : "false");
    if (s === "busy") box.setAttribute("aria-busy", "true"); else box.removeAttribute("aria-busy");
    if (s === "error") box.setAttribute("aria-invalid", "true");
    else if (s === "done") box.removeAttribute("aria-invalid");
    if (this.text) this.text.textContent = this.textFor(s);
    if (this.status) this.status.textContent = s === "idle" ? "" : this.textFor(s);
  };

  Widget.prototype.setState = function (s) {
    this.state = s;
    this.render();
  };

  Widget.prototype.reset = function () {
    this.run++;
    this.expires = null;
    if (this.input) this.input.value = "";
    this.setState("idle");
  };

  Widget.prototype.isFresh = function () {
    return this.expires === null || Date.now() / 1000 < this.expires - EXPIRY_MARGIN;
  };

  Widget.prototype.start = async function () {
    if (this.state === "busy") return;
    if (this.state === "done") {
      if (this.isFresh()) return;
      this.reset();
    }
    var run = ++this.run, self = this;
    var cancelled = function () { return run !== self.run; };
    this.setState("busy");
    if (this.input) this.input.value = "";
    try {
      if (!window.crypto || !crypto.subtle || !window.fetch || !window.TextEncoder) throw new Error("unsupported");
      var resp = await fetch(this.url, { method: "GET", cache: "no-store", credentials: "same-origin", headers: { Accept: "application/json" } });
      if (!resp.ok) throw new Error("http " + resp.status);
      var c = await resp.json();
      if (!validChallenge(c)) throw new Error("bad challenge");
      var number = await solve(c, cancelled);
      if (cancelled()) return;
      if (number === null) throw new Error("not solved");
      this.input.value = btoa(JSON.stringify({
        algorithm: c.algorithm, challenge: c.challenge, number: number, salt: c.salt, signature: c.signature
      }));
      this.expires = expiresOf(c.salt);
      this.setState("done");
      this.flushPending();
    } catch (e) {
      if (cancelled()) return;
      this.pending = null;
      if (this.input) this.input.value = "";
      this.setState("error");
    }
  };

  Widget.prototype.flushPending = function () {
    if (!this.pending || !this.form) return;
    var submitter = this.pending.submitter;
    this.pending = null;
    if (typeof this.form.requestSubmit === "function") {
      if (submitter && submitter.form === this.form) this.form.requestSubmit(submitter);
      else this.form.requestSubmit();
    } else {
      this.form.submit();
    }
  };

  Widget.prototype.bind = function () {
    var self = this, box = this.box;
    box.addEventListener("click", function () { self.start(); });
    box.addEventListener("keydown", function (ev) {
      if (ev.key === " " || ev.key === "Spacebar" || ev.key === "Enter") {
        ev.preventDefault();
        self.start();
      }
    });
    if (!this.form) return;
    this.form.addEventListener("focusin", function (ev) {
      if (ev.target !== box && self.state === "idle") self.start();
    });
    this.form.addEventListener("submit", function (ev) {
      if (self.state === "done" && self.isFresh() && self.input && self.input.value) return;
      ev.preventDefault();
      self.pending = { submitter: ev.submitter || null };
      if (self.state === "error") self.run++;   // retry from scratch
      if (self.state !== "busy") {
        if (self.state === "done") self.reset();
        self.state = "idle";
        self.start();
      }
    });
  };

  function init() {
    var boxes = document.querySelectorAll("[data-altcha]");
    var widgets = [];
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].__altcha) continue;
      boxes[i].__altcha = new Widget(boxes[i]);
      widgets.push(boxes[i].__altcha);
    }
    // A page restored from the back/forward cache may hold an already used payload: start over.
    window.addEventListener("pageshow", function (ev) {
      if (!ev.persisted) return;
      for (var j = 0; j < widgets.length; j++) { widgets[j].pending = null; widgets[j].reset(); }
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
