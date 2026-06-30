const $ = (s) => document.querySelector(s);

// Kullanıcı girdisini HTML'e yapıştırmadan önce kaçır — dashboard'un kendisini
// XSS'e karşı korur. (İronik ama gerekli: payload test araçları kendi UI'larında
// payload'ı güvenli görüntülemek zorundadır.)
function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
const urlInput = $("#url"), bodyInput = $("#body"), methodSel = $("#method");
const submitBtn = $("#submit-btn"), checkLive = $("#check-live");

async function loadPresets() {
  const r = await fetch("/api/presets");
  const data = await r.json();
  const box = $("#presets");
  box.innerHTML = "";
  for (const [group, items] of Object.entries(data)) {
    const g = document.createElement("div");
    g.className = "preset-group";
    g.innerHTML = `<div class="gn">${group}</div><div class="gl"></div>`;
    const list = g.querySelector(".gl");
    items.forEach((p) => {
      const b = document.createElement("button");
      b.className = "preset-btn";
      b.textContent = p;
      b.title = p;
      b.onclick = () => { urlInput.value = p; methodSel.value = "GET"; };
      list.appendChild(b);
    });
    box.appendChild(g);
  }
}

function setCard(layer, blocked, html) {
  const c = document.querySelector(`.card[data-layer=${layer}]`);
  c.classList.remove("pending", "block", "allow");
  if (blocked === true) c.classList.add("block");
  else if (blocked === false) c.classList.add("allow");
  c.querySelector(".card-b").innerHTML = html;
}

function verdictHtml(blocked) {
  return blocked
    ? `<div class="verdict block">⛔ ENGELLE</div>`
    : `<div class="verdict allow">✅ GEÇİR</div>`;
}

async function evaluate() {
  submitBtn.disabled = true;
  submitBtn.textContent = "Değerlendiriliyor...";
  document.querySelectorAll(".card").forEach((c) => {
    c.className = "card pending";
    c.querySelector(".card-b").textContent = "— işleniyor —";
  });
  $("#crs-matched").textContent = "—";

  try {
    const res = await fetch("/api/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: urlInput.value,
        body: bodyInput.value,
        method: methodSel.value,
        check_live: checkLive.checked,
      }),
    });
    const r = await res.json();

    setCard("crs", r.crs.blocked,
      `${verdictHtml(r.crs.blocked)}
       Skor: <span class="metric">${esc(r.crs.score)}</span> (norm ${esc(r.crs.score_norm)})<br>
       Eşleşen: ${esc(r.crs.matched.length)} kural<br>
       Aile: ${esc(r.crs.families.join(", ") || "—")}`);

    setCard("ml", r.ml.blocked,
      `${verdictHtml(r.ml.blocked)}
       Olasılık: <span class="metric">${esc(r.ml.proba)}</span><br>
       Eşik: 0.50`);

    setCard("hybrid", r.hybrid.blocked,
      `${verdictHtml(r.hybrid.blocked)}
       Skor: <span class="metric">${esc(r.hybrid.score)}</span><br>
       0.4·CRS + 0.6·ML, eşik 0.50 (CRS≥5 ise direkt BLOCK)`);

    if (r.live.available) {
      setCard("live", r.live.blocked,
        `${verdictHtml(r.live.blocked)}
         HTTP <span class="metric">${esc(r.live.status)}</span><br>
         Docker:8081`);
    } else {
      const c = document.querySelector(`.card[data-layer=live]`);
      c.className = "card pending";
      c.querySelector(".card-b").innerHTML =
        `<em>Docker WAF erişilemez</em><br>
         <small>${esc(r.live.error || "kapalı")}</small><br>
         <small>docker compose up -d</small>`;
    }

    $("#crs-matched").textContent = r.crs.matched.length
      ? r.crs.matched.map((m) => `[${m.id}] ${m.family}: ${m.msg}`).join("\n")
      : "(eşleşme yok — istek temiz görünüyor)";

    // SPA → backend çeviri uyarısı
    const tBox = $("#translation");
    if (r.spa_translation) {
      tBox.style.display = "block";
      tBox.innerHTML =
        `<strong>SPA route algılandı.</strong> Tarayıcı bar'ındaki <code>#${esc(r.spa_translation.spa_route)}</code> ` +
        `Angular tarafından arka planda <code>${esc(r.spa_translation.backend_method)} ${esc(r.spa_translation.backend_url)}</code> çağrısına dönüşür. ` +
        `WAF ancak bu backend isteğini görür. Dashboard senin yerine bu çeviriyi yaptı.`;
    } else {
      tBox.style.display = "none";
    }
  } catch (e) {
    alert("Hata: " + e.message);
  }
  submitBtn.disabled = false;
  submitBtn.textContent = "⚡ Değerlendir";
  await refreshHistory();
}

function badge(blocked, fallback) {
  if (blocked === undefined || blocked === null)
    return `<span class="badge na">${fallback || "—"}</span>`;
  return blocked
    ? `<span class="badge block">BLOCK</span>`
    : `<span class="badge allow">PASS</span>`;
}

async function refreshHistory() {
  const r = await fetch("/api/history");
  const rows = await r.json();
  const tb = document.querySelector("#history tbody");
  tb.innerHTML = "";
  // Pasif izleyici durumu
  const passive = rows.filter((x) => x.source === "passive");
  $("#passive-count").textContent = passive.length;
  $("#last-passive").textContent = passive[0]?.ts || "henüz yok";
  rows.forEach((row) => {
    const tr = document.createElement("tr");
    let srcIcon = "📝", srcTitle = "Dashboard form testi";
    if (row.source === "passive") {
      srcIcon = "🌐"; srcTitle = `Pasif: ${esc(row.client_ip || "")} | ${esc(row.user_agent || "")}`;
    } else if (row.source === "browser") {
      srcIcon = "🪝"; srcTitle = `Tarayıcı hook: ${row.browser_event || ""}`;
    }
    tr.innerHTML = `
      <td><span title="${srcTitle}">${srcIcon}</span> ${esc(row.ts)}</td>
      <td class="url" title="${esc(row.url)}">${esc(row.method || "")} ${esc(row.url)}</td>
      <td>${badge(row.crs.blocked)} <small>(${esc(row.crs.score)})</small></td>
      <td><span class="metric">${esc(row.ml.proba)}</span></td>
      <td>${badge(row.hybrid.blocked)} <small>(${esc(row.hybrid.score)})</small></td>
      <td>${row.live.available
        ? badge(row.live.blocked) + ` <small>${esc(row.live.status)}</small>`
        : badge(null, "kapalı")}</td>
      <td><small>${esc(row.elapsed_ms || "")}</small></td>`;
    tb.appendChild(tr);
  });
}

submitBtn.addEventListener("click", evaluate);
$("#copy-snippet")?.addEventListener("click", () => {
  const text = $("#snippet").textContent;
  navigator.clipboard.writeText(text).then(() => {
    const b = $("#copy-snippet");
    const old = b.textContent;
    b.textContent = "✅ Kopyalandı";
    setTimeout(() => (b.textContent = old), 1500);
  });
});
urlInput.addEventListener("keydown", (e) => { if (e.key === "Enter") evaluate(); });

loadPresets();
refreshHistory();
setInterval(refreshHistory, 1500);  // pasif trafik için daha sık
