/* 기말 성적 조회: 학번|이름 → PBKDF2 → (lookup tag, AES-GCM key) → 레코드 복호화 */
(function () {
  "use strict";
  const D = window.GRADE_DATA;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const hex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  const normId = (v) => String(v || "").replace(/\D/g, "");
  const normName = (v) => String(v || "").replace(/\s+/g, "");

  async function lookup(id, name) {
    const pw = enc.encode(`${normId(id)}|${normName(name)}`);
    const base = await crypto.subtle.importKey("raw", pw, "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: b64(D.salt), iterations: D.iterations }, base, 512);
    const tag = hex(bits.slice(0, 32));
    const rec = D.records.find((r) => r.k === tag);
    if (!rec) return null;
    const key = await crypto.subtle.importKey("raw", bits.slice(32, 64), "AES-GCM", false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(rec.iv) }, key, b64(rec.ct));
    return JSON.parse(dec.decode(pt));
  }

  const fmt = (x) => (Number.isInteger(x) ? String(x) : x.toFixed(2).replace(/0+$/, "").replace(/\.$/, ""));
  const pct = (w) => Math.round(w * 100) + "%";

  function renderStats() {
    const host = document.getElementById("stats");
    if (!host) return;
    host.innerHTML = Object.keys(D.stats).sort().map((sec) => {
      const s = D.stats[sec];
      const row = (lbl, st, cls) =>
        `<tr${cls ? ` class="${cls}"` : ""}><td>${lbl}</td><td>${st.mean.toFixed(2)}</td><td>${st.sd.toFixed(2)}</td></tr>`;
      return `
      <section class="card stat" aria-label="${sec}분반 통계">
        <h2>${sec}분반${s.label ? ` <span class="muted">(${s.label}, ${s.n}명)</span>` : ` <span class="muted">(${s.n}명)</span>`}</h2>
        <table class="stattbl">
          <thead><tr><th>구분</th><th>평균</th><th>표준편차</th></tr></thead>
          <tbody>
            ${row("중간고사 (100)", s.mid)}
            ${row("기말고사 (100)", s.fin)}
            ${row("최종 총점 (100)", s.total, "total")}
          </tbody>
        </table>
      </section>`;
    }).join("");
  }

  function renderResult(r) {
    const w = D.weights || { mid: 0.3, fin: 0.45, att: 0.25 };
    return `
      <div>
        <div class="muted">${r.sec}분반</div>
        <div class="who">${r.name} <span class="muted">${r.id}</span></div>
      </div>
      <div class="scores">
        <div class="score"><div class="lbl">중간고사 총점</div><div class="val">${fmt(r.mid)} <small>/ 100</small></div></div>
        <div class="score"><div class="lbl">기말고사 총점</div><div class="val">${fmt(r.fin)} <small>/ 100</small></div></div>
      </div>
      <div class="gradebox">
        <div class="lbl">최종 등급 (Grade)</div>
        <div class="grade-badge">${r.grade}</div>
      </div>
      <p class="note">최종 총점 ${fmt(r.total)}점 = 중간 ${pct(w.mid)} + 기말 ${pct(w.fin)} + 출석 ${pct(w.att)} (출석 ${fmt(r.att)}점). 이의가 있으면 담당 교수에게 문의하세요.</p>`;
  }

  function bind() {
    const form = document.getElementById("lookup");
    if (!form) return;
    const out = document.getElementById("result");
    const btn = form.querySelector("button");
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const id = form.elements.sid.value, name = form.elements.sname.value;
      out.className = "card result";
      if (normId(id).length < 6 || !normName(name)) {
        out.innerHTML = `<p class="err">학번과 이름을 모두 입력하세요.</p>`;
        out.hidden = false; return;
      }
      btn.disabled = true; out.hidden = false;
      out.innerHTML = `<p class="muted">조회 중…</p>`;
      try {
        const r = await lookup(id, name);
        out.innerHTML = r ? renderResult(r)
          : `<p class="err">일치하는 기록이 없습니다. 학번(숫자 8자리)과 이름(띄어쓰기 없이)을 다시 확인하세요.</p>`;
      } catch (e) {
        out.innerHTML = `<p class="err">조회 중 오류가 발생했습니다. 최신 브라우저(Chrome, Edge, Safari)에서 다시 시도하세요.</p>`;
      } finally {
        btn.disabled = false;
      }
    });
  }

  window.GradeLookup = { lookup, renderResult };
  document.addEventListener("DOMContentLoaded", () => { renderStats(); bind(); });
})();
