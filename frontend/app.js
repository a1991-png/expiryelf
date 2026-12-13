document.getElementById("start").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("msg");
  msg.className = "msg";
  msg.textContent = "Setting up your monitor…";
  try {
    const res = await fetch("/api/signup", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        email: document.getElementById("email").value,
        url: document.getElementById("url").value,
        owns_site: document.getElementById("owns").checked,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Something went wrong.");
    msg.className = "msg ok";
    msg.textContent = "You're in. We're now watching " + data.monitor.url +
      " and will email you if it goes down or its SSL/domain is expiring.";
    e.target.reset();
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = err.message;
  }
});
