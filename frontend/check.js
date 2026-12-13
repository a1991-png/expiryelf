function daysBadge(days) {
  if (days === null || days === undefined) return '<span class="badge unknown">unknown</span>';
  if (days < 0) return '<span class="badge bad">expired ' + Math.abs(days) + 'd ago</span>';
  if (days <= 7) return '<span class="badge bad">' + days + ' days left</span>';
  if (days <= 30) return '<span class="badge warn">' + days + ' days left</span>';
  return '<span class="badge good">' + days + ' days left</span>';
}

function fmtDate(iso) {
  if (!iso) return "—";
  return new Date(iso).toUTCString().replace(" GMT", " UTC");
}

document.getElementById("check-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("check-msg");
  const out = document.getElementById("check-result");
  const btn = document.getElementById("check-btn");
  const url = document.getElementById("check-url").value.trim();
  msg.className = "msg";
  msg.textContent = "Checking " + url + " …";
  out.innerHTML = "";
  btn.disabled = true;
  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({url: url}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Check failed.");
    msg.textContent = "";
    const up = data.ok
      ? '<span class="badge good">up</span> HTTP ' + data.status_code +
        (data.response_ms != null ? " · " + data.response_ms + " ms" : "")
      : '<span class="badge bad">problem</span> ' + (data.error || "unreachable");
    out.innerHTML =
      '<table class="result">' +
      "<tr><th>Site</th><td>" + up + "</td></tr>" +
      "<tr><th>SSL certificate</th><td>" + daysBadge(data.ssl_days_left) +
        "<br><small>expires " + fmtDate(data.ssl_expires_at) + "</small></td></tr>" +
      "<tr><th>Domain registration</th><td>" + daysBadge(data.domain_days_left) +
        "<br><small>expires " + fmtDate(data.domain_expires_at) + "</small></td></tr>" +
      "</table>" +
      '<p class="cta-row">Want an email before these dates sneak up? ' +
      '<a href="index.html#start">Monitor this site free</a> — 3 monitors, no card.</p>';
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = err.message;
  } finally {
    btn.disabled = false;
  }
});
