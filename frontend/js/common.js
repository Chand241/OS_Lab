window.SV = {
  user: null,
  csrfToken: null,

  getCookie(name) {
    const m = document.cookie.match(new RegExp("(^| )" + name + "=([^;]+)"));
    return m ? decodeURIComponent(m[2]) : null;
  },

  async api(url, options = {}) {
    const headers = options.headers ? { ...options.headers } : {};
    const method = (options.method || "GET").toUpperCase();
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const csrf = this.csrfToken || this.getCookie("sharevault_csrf");
      if (csrf) headers["X-CSRF-Token"] = csrf;
    }
    const res = await fetch(url, { credentials: "same-origin", ...options, headers });
    if (res.status === 401 && !window.location.pathname.endsWith("index.html") && window.location.pathname !== "/") {
      window.location.href = "/index.html";
      throw new Error("Unauthorized");
    }
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.detail || `Request failed (${res.status})`);
    return data;
  },

  formatBytes(bytes) {
    if (!bytes) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${(bytes / Math.pow(k, i)).toFixed(2)} ${sizes[i]}`;
  },

  toast(msg, isError = false) {
    let el = document.getElementById("sv-toast");
    if (!el) {
      el = document.createElement("div");
      el.id = "sv-toast";
      el.className = "toast";
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.style.borderColor = isError ? "var(--danger)" : "var(--success)";
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 3500);
  },

  initTheme() {
    const saved = localStorage.getItem("sv_theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
  },

  toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("sv_theme", next);
  },

  async initShell(activePage) {
    this.initTheme();
    try {
      const me = await this.api("/api/auth/me");
      this.user = me;
      this.csrfToken = me.csrf_token;
    } catch {
      return null;
    }

    const nav = document.getElementById("sidebar-nav");
    if (nav) {
      const links = [
        { href: "/dashboard.html", label: "Dashboard", id: "dashboard", adminOnly: false },
        { href: "/files.html", label: "File Manager", id: "files", adminOnly: false },
        { href: "/transfers.html", label: "Transfer Manager", id: "transfers", adminOnly: false },
        { href: "/storage.html", label: "Storage & Quotas", id: "storage", adminOnly: false },
        { href: "/locks.html", label: "File Lock Manager", id: "locks", adminOnly: false },
        { href: "/users.html", label: "Users & Permissions", id: "users", adminOnly: true },
        { href: "/monitoring.html", label: "Process & Samba Monitor", id: "monitoring", adminOnly: true },
      ];
      nav.innerHTML = links
        .filter((l) => !l.adminOnly || this.user.role === "admin")
        .map((l) => `<a href="${l.href}" class="${l.id === activePage ? "active" : ""}"><span>${l.label}</span></a>`)
        .join("");
    }

    const userBadge = document.getElementById("user-badge");
    if (userBadge) {
      const roleCls = this.user.role === "admin" ? "badge-info" : (this.user.role === "editor" ? "badge-ok" : "badge-warn");
      userBadge.className = `badge ${roleCls}`;
      userBadge.textContent = `${this.user.username} • ${this.user.role.toUpperCase()}`;
    }

    const themeBtn = document.getElementById("theme-toggle");
    if (themeBtn) themeBtn.onclick = () => this.toggleTheme();

    const logoutBtn = document.getElementById("logout-btn");
    if (logoutBtn) {
      logoutBtn.onclick = async () => {
        await this.api("/api/auth/logout", { method: "POST" });
        window.location.href = "/index.html";
      };
    }
    return this.user;
  },
};
