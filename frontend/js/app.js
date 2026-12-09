async function checkHealth() {
  const banner = document.getElementById("health-banner");
  if (!banner) return;
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    if (res.ok && data.status === "ok") {
      banner.textContent = `Backend Online (${data.platform}) • Share Root: ${data.share_root}`;
      banner.classList.add("ok");
    } else {
      banner.textContent = "Backend returned unexpected status";
      banner.classList.add("err");
    }
  } catch (err) {
    banner.textContent = "Cannot reach ShareVault API";
    banner.classList.add("err");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  checkHealth();
  const form = document.getElementById("login-form");
  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const msg = document.getElementById("login-message");
      msg.classList.add("hidden");
      const username = document.getElementById("username").value.trim();
      const password = document.getElementById("password").value;
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password }),
        });
        const data = await res.json();
        if (!res.ok) {
          msg.textContent = data.detail || "Login failed";
          msg.classList.remove("hidden");
          return;
        }
        window.location.href = data.role === "admin" ? "/dashboard.html" : "/files.html";
      } catch (err) {
        msg.textContent = "Network error during login";
        msg.classList.remove("hidden");
      }
    });
  }
});
