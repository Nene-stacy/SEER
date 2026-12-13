import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const LANDING_PAGE = fileURLToPath(new URL("./landing/index.html", import.meta.url));

/**
 * In development, answer the site's root with the public landing page, the
 * way Caddy does in a real install, so `npm run dev` opens on the same first
 * page a new user sees. Its buttons lead into the dashboard at /app/.
 */
function landingPage(): Plugin {
  return {
    name: "seer-landing-page",
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        const path = (request.url ?? "").split("?")[0];

        if (path !== "/" && path !== "/index.html") {
          next();
          return;
        }

        response.setHeader("Content-Type", "text/html; charset=utf-8");
        // Read on every request, so edits to the landing page show on refresh.
        response.end(readFileSync(LANDING_PAGE));
      });
    },
  };
}

export default defineConfig({
  plugins: [landingPage(), react(), tailwindcss()],
  // The dashboard is served from /app in production (see backend/app/main.py
  // and compose.yaml), so its own asset URLs must be rooted there too.
  base: "/app/",
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    // Open the browser on the landing page, as a new user would see SEER.
    open: "/",
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8001",
        changeOrigin: true,
      },
      "/health": {
        target: "http://127.0.0.1:8001",
        changeOrigin: true,
      },
    },
  },
});
