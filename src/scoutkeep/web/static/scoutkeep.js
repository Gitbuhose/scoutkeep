// Small helpers for the UI: live refresh, Ctrl+K search, tile form preview, drag and drop, toast.
(function () {
  "use strict";

  // Live refresh: the server sends "changed" when something on screen should change; elements with
  // hx-trigger="sk-changed from:body" then load themselves again.
  function connectEvents() {
    if (!window.EventSource || !document.querySelector("[hx-trigger*='sk-changed']")) return;
    // A browser allows only 6 connections per server over HTTP/1.1, and every open stream holds one.
    // So only a visible tab keeps its stream; a tab coming back reconnects, and the first event
    // (how things are now) refreshes the page if something changed while it was in the background.
    var scope = document.getElementById("scan-status") ? "scans" : document.getElementById("map-body") ? "map" : "dashboard";
    var es = null;
    // the state token of what the page shows: from the page itself, then from the last event
    var last = document.body.dataset.state ? JSON.stringify(document.body.dataset.state) : null;
    var pending = null; // a change that came while a dialog was open
    function refresh(token) {
      last = token;
      pending = null;
      if (window.htmx) window.htmx.trigger(document.body, "sk-changed");
    }
    function open() {
      if (es) return;
      es = new EventSource("/events?scope=" + scope + "&theme=" + document.documentElement.dataset.theme);
      es.addEventListener("changed", function (ev) {
        if (last === null) last = ev.data;
        if (ev.data === last) return;
        // nothing is reloaded under an open dialog (e.g. the search); that waits until it closes
        if (document.querySelector(".editing") || document.querySelector("dialog[open]")) {
          pending = ev.data;
          return;
        }
        refresh(ev.data);
      });
      // refused (not just interrupted): the session has ended; the refresh then leads to the login page
      es.addEventListener("error", function () {
        if (es && es.readyState === EventSource.CLOSED) refresh(last);
      });
    }
    document.addEventListener("close", function (ev) {
      if (pending !== null && ev.target.tagName === "DIALOG") refresh(pending);
    }, true);
    function close() {
      if (es) { es.close(); es = null; }
    }
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) close(); else open();
    });
    window.addEventListener("pagehide", close);
    window.addEventListener("pageshow", function () { if (!document.hidden) open(); });
    if (!document.hidden) open();
  }

  // Dashboard tabs: "All" or one category. The address (?cat=3) holds the choice, so a reload, a
  // bookmark and the back button keep it, and a live refresh (which brings all) gets it applied again.
  function setupCatTabs() {
    function bar() { return document.querySelector("[data-cat-tabs]"); }
    if (!document.getElementById("dashboard-body") || document.querySelector(".editing")) return;
    function apply() {
      var nav = bar();
      var id = new URLSearchParams(location.search).get("cat") || "";
      var tabs = nav ? Array.prototype.slice.call(nav.querySelectorAll("[data-tab]")) : [];
      // a category that is gone (or the only one left, without a bar): show all
      if (!tabs.some(function (a) { return a.dataset.tab === id; })) id = "";
      tabs.forEach(function (a) {
        if (a.dataset.tab === id) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
      });
      document.querySelectorAll(".cats > [data-cat]").forEach(function (sec) {
        sec.hidden = id !== "" && sec.dataset.cat !== id;
      });
      document.querySelector(".cats").classList.toggle("one", id !== "");
    }
    function reveal() { // on a phone the bar scrolls sideways
      var nav = bar();
      var a = nav && nav.querySelector("[aria-current]");
      if (a) nav.scrollLeft = a.offsetLeft - nav.offsetLeft - (nav.clientWidth - a.offsetWidth) / 2;
    }
    document.addEventListener("click", function (e) {
      var a = e.target.closest("[data-tab]");
      if (!a || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      e.preventDefault();
      if (a.href !== location.href) history.pushState(null, "", a.href);
      apply();
      reveal();
    });
    window.addEventListener("popstate", function () { apply(); reveal(); });
    var scrolled = 0;
    document.body.addEventListener("htmx:beforeSwap", function () { if (bar()) scrolled = bar().scrollLeft; });
    document.body.addEventListener("htmx:afterSwap", function () {
      apply();
      if (bar()) bar().scrollLeft = scrolled;
    });
    reveal();
  }

  // Ctrl+K (or /): search over the tiles of the dashboard.
  function setupFinder() {
    var dlg = document.getElementById("finder");
    if (!dlg) return;
    var input = dlg.querySelector("input");
    var list = dlg.querySelector("ul");
    var none = dlg.querySelector(".none");
    var selected = 0;

    function tiles() {
      return Array.prototype.slice.call(document.querySelectorAll("a.tile[data-name]"));
    }
    function render() {
      var q = input.value.trim().toLowerCase();
      var hits = tiles().filter(function (a) {
        return !q || a.dataset.name.toLowerCase().indexOf(q) >= 0 || a.dataset.url.toLowerCase().indexOf(q) >= 0;
      }).slice(0, 12);
      list.textContent = "";
      hits.forEach(function (a, i) {
        var li = document.createElement("li");
        var link = document.createElement("a");
        link.href = a.href;
        link.target = "_blank";
        link.rel = "noopener";
        link.setAttribute("role", "option");
        link.setAttribute("aria-selected", i === selected ? "true" : "false");
        link.appendChild(a.querySelector(".ico").cloneNode(true));
        link.appendChild(document.createTextNode(a.dataset.name));
        var small = document.createElement("small");
        small.textContent = a.querySelector(".state") ? a.querySelector(".state").textContent : "";
        link.appendChild(small);
        link.addEventListener("click", function () { dlg.close(); });
        li.appendChild(link);
        list.appendChild(li);
      });
      none.hidden = hits.length > 0;
      return hits;
    }
    function open() {
      if (dlg.open) return;
      input.value = "";
      selected = 0;
      render();
      dlg.showModal();
      input.focus();
    }
    document.querySelectorAll("[data-open-finder]").forEach(function (b) { b.addEventListener("click", open); });
    document.addEventListener("keydown", function (e) {
      var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); open(); }
      else if (e.key === "/" && !typing && !dlg.open) { e.preventDefault(); open(); }
    });
    input.addEventListener("input", function () { selected = 0; render(); });
    input.addEventListener("keydown", function (e) {
      var links = list.querySelectorAll("a");
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if (!links.length) return;
        selected = (selected + (e.key === "ArrowDown" ? 1 : links.length - 1)) % links.length;
        links.forEach(function (l, i) { l.setAttribute("aria-selected", i === selected ? "true" : "false"); });
        links[selected].scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter") {
        e.preventDefault();
        if (links[selected]) { window.open(links[selected].href, "_blank", "noopener"); dlg.close(); }
      }
    });
  }

  // Tile form: live preview of name, category and icon.
  function setupTileForm(root) {
    var form = (root || document).querySelector("[data-tile-form]");
    if (!form || form.dataset.ready) return;
    form.dataset.ready = "1";
    var name = form.querySelector("[data-field=name]");
    var cat = form.querySelector("[data-field=cat]"); // empty value: a new category, its name is in newCat
    var newCat = form.querySelector("[data-field=new-cat]");
    var ref = form.querySelector("[data-field=icon]");
    var pName = form.querySelector("[data-preview-name]");
    var pCat = form.querySelector("[data-preview-cat]");
    var pIcon = form.querySelector("[data-preview-icon]");

    function letters(text) {
      var words = text.replace(/[-_]/g, " ").split(/\s+/).filter(function (w) { return /^[\p{L}\p{N}]/u.test(w); });
      if (words.length >= 2) return (words[0][0] + words[1][0]).toUpperCase();
      var w = words[0] || "?";
      return w.slice(0, 2).toUpperCase();
    }
    function update() {
      var l = letters(name.value);
      pName.textContent = name.value;
      pCat.textContent = cat.value || newCat.value;
      newCat.required = !cat.value;
      form.querySelectorAll("[data-choice=letter] .ico, [data-choice=lib] .ico:not(.img)").forEach(function (s) {
        if (!s.querySelector("img")) s.textContent = l;
      });
      var kind = (form.querySelector("input[name=icon_kind]:checked") || {}).value;
      var chosen = form.querySelector("[data-choice=" + kind + "] .ico");
      if (chosen) {
        pIcon.textContent = "";
        var copy = chosen.cloneNode(true);
        copy.style.width = copy.style.height = "68px";
        copy.style.borderRadius = "22px";
        copy.style.fontSize = "22px";
        var img = copy.querySelector("img");
        if (img) { img.style.width = img.style.height = "44px"; }
        pIcon.appendChild(copy);
      }
    }
    function updateLib() {
      var span = form.querySelector("[data-choice=lib]");
      var v = ref.value.trim().toLowerCase();
      var ico = span.querySelector(".ico");
      ico.textContent = "";
      if (/^[a-z0-9][a-z0-9-]*$/.test(v)) {
        ico.classList.add("img");
        var img = document.createElement("img");
        img.alt = "";
        img.src = "/icons/lib/" + v;
        img.onerror = function () { ico.classList.remove("img"); img.replaceWith(document.createTextNode(letters(name.value))); update(); };
        img.onload = update;
        ico.appendChild(img);
      } else {
        ico.classList.remove("img");
        ico.textContent = letters(name.value);
      }
      update();
    }
    name.addEventListener("input", update);
    cat.addEventListener("change", function () {
      update();
      if (!cat.value) newCat.focus();
    });
    newCat.addEventListener("input", update);
    var timer;
    ref.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(function () {
        updateLib();
        var lib = form.querySelector("input[name=icon_kind][value=lib]");
        if (ref.value.trim()) lib.checked = true;
        update();
      }, 300);
    });
    form.querySelectorAll("input[name=icon_kind]").forEach(function (r) { r.addEventListener("change", update); });
    update();
  }

  // Edit mode: drag tiles (also into another category) and categories.
  function setupSortable() {
    var cats = document.querySelector(".editing[data-sortable-cats]");
    if (!cats || !window.Sortable) return;
    function save() {
      var payload = { categories: [] };
      cats.querySelectorAll("[data-cat]").forEach(function (sec) {
        payload.categories.push({
          id: Number(sec.dataset.cat),
          tiles: Array.prototype.map.call(sec.querySelectorAll("[data-tile]"), function (t) { return Number(t.dataset.tile); })
        });
      });
      fetch("/tiles/order", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
    }
    // forceFallback: Sortable's own mouse/touch dragging instead of the browser's drag and drop,
    // which behaves the same in every browser (and can be driven by browser tests)
    var common = { animation: 150, forceFallback: true, onEnd: save };
    window.Sortable.create(cats, Object.assign({ handle: "[data-cat-handle]", draggable: "[data-cat]" }, common));
    cats.querySelectorAll("[data-tiles]").forEach(function (box) {
      window.Sortable.create(box, Object.assign({ group: "tiles", draggable: "[data-tile]", filter: "a, button, input", preventOnFilter: false }, common));
    });
  }

  // Newly discovered: mark the card whose accept form is open.
  function setupCards() {
    document.addEventListener("click", function (e) {
      var a = e.target.closest("[data-select-card]");
      if (!a) return;
      document.querySelectorAll(".card.selected").forEach(function (c) { c.classList.remove("selected"); });
      a.closest(".card").classList.add("selected");
    });
    document.body.addEventListener("htmx:afterSwap", function (e) {
      setupTileForm(e.detail.target);
      if (e.detail.target.id === "side" && window.matchMedia("(max-width: 900px)").matches) {
        e.detail.target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  }

  // The switches in the header (look, language): the same page, with its tab or open form. Once the
  // choice is in the cookie it leaves the address, so that a reload or a bookmark does not switch back.
  function setupSwitches() {
    var u = new URL(location.href);
    ["theme", "lang"].forEach(function (key) {
      if (!u.searchParams.has(key) || document.cookie.split("; ").indexOf(key + "=" + u.searchParams.get(key)) < 0) return;
      u.searchParams.delete(key);
      history.replaceState(null, "", u.pathname + u.search + u.hash);
    });
    document.querySelectorAll("[data-keep-address]").forEach(function (a) {
      var choice = new URLSearchParams(a.getAttribute("href"));
      a.addEventListener("click", function () {
        var here = new URLSearchParams(location.search);
        choice.forEach(function (value, key) { here.set(key, value); });
        a.href = "?" + here;
      });
    });
  }

  // Theme Leitstand: the clock above the radar. A refresh (every status check, as the response times
  // change) replaces the radar; its animations then go on where the old ones were.
  function setupRadar() {
    function inStep() {
      var scope = document.querySelector(".scope");
      if (scope && scope.getAnimations) scope.getAnimations({ subtree: true }).forEach(function (a) { a.startTime = 0; });
    }
    function tick() {
      var el = document.querySelector("[data-clock]"); // looked up each time, a refresh replaces it
      if (el) el.textContent = new Date().toLocaleTimeString(document.documentElement.lang, { hour12: false });
    }
    if (document.documentElement.dataset.theme !== "leitstand") return;
    tick();
    inStep();
    setInterval(tick, 1000);
    document.body.addEventListener("htmx:afterSwap", function () { tick(); inStep(); });
  }

  // Network map: a click on a square with services marks it and its card, the address (#ip-...) holds the
  // choice; any other square only says what it is. A live refresh brings a new map, marked again here.
  function setupMap() {
    if (!document.getElementById("map-body")) return;
    var text = null; // the last square without a card that was clicked
    function mark() {
      document.querySelectorAll("#map-body .picked").forEach(function (el) { el.classList.remove("picked"); });
      var hash = location.hash;
      var cell = Array.prototype.filter.call(document.querySelectorAll("[data-net-map] .cell"), function (c) {
        return text !== null ? c.textContent === text : hash && c.getAttribute("href") === hash;
      })[0];
      var card = text === null && hash ? document.getElementById(hash.slice(1)) : null;
      if (cell) cell.classList.add("picked");
      if (card) card.classList.add("picked");
      var line = document.querySelector("[data-net-picked]");
      if (line) line.textContent = cell ? cell.title : "";
      return card;
    }
    document.addEventListener("click", function (e) {
      var c = e.target.closest("[data-net-map] .cell");
      if (!c || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      var href = c.getAttribute("href");
      if (href && href[0] !== "#") return; // hidden services: to their list
      if (href) e.preventDefault();
      text = href ? null : c.textContent;
      history.replaceState(null, "", href || location.pathname + location.search);
      var card = mark();
      if (card) {
        var calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        card.scrollIntoView({ behavior: calm ? "auto" : "smooth", block: "nearest" });
        if (e.detail === 0) card.focus({ preventScroll: true }); // by keyboard: go on in the card
      }
    });
    window.addEventListener("hashchange", function () { text = null; mark(); });
    // afterSettle too: until then htmx gives elements with an id their old attributes, then the new ones
    ["htmx:afterSwap", "htmx:afterSettle"].forEach(function (ev) { document.body.addEventListener(ev, mark); });
    mark();
  }

  // An icon that does not load shows the initials instead. Done here and not in an onerror attribute:
  // the pages allow no inline script (Content-Security-Policy).
  function setupIcons() {
    function letters(img) {
      if (img.dataset.letters === undefined || !img.parentNode) return;
      img.parentNode.classList.remove("img");
      img.replaceWith(document.createTextNode(img.dataset.letters));
    }
    // "error" does not bubble, but it can be caught on the way down; that also covers parts loaded later
    document.addEventListener("error", function (e) {
      if (e.target && e.target.tagName === "IMG") letters(e.target);
    }, true);
    // Pictures that failed before this script ran. A loaded SVG may report no width either, so ask again.
    document.querySelectorAll("img[data-letters]").forEach(function (img) {
      if (!img.complete || img.naturalWidth > 0 || !img.getAttribute("src")) return;
      var probe = new Image();
      probe.onerror = function () { letters(img); };
      probe.src = img.src;
    });
  }

  function setupToast() {
    var t = document.querySelector("[data-autohide]");
    if (!t) return;
    setTimeout(function () { t.classList.add("gone"); setTimeout(function () { t.remove(); }, 600); }, 8000);
    if (location.search.indexOf("toast=") >= 0 && history.replaceState) {
      var u = new URL(location.href);
      ["toast", "svc", "prev"].forEach(function (k) { u.searchParams.delete(k); });
      history.replaceState(null, "", u.pathname + (u.search || ""));
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    setupIcons();
    connectEvents();
    setupCatTabs();
    setupFinder();
    setupTileForm();
    setupSortable();
    setupCards();
    setupSwitches();
    setupRadar();
    setupMap();
    setupToast();
  });
})();
