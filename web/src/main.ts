import "@xterm/xterm/css/xterm.css";
import "./styles/main.css";
import { App } from "./ui/app";

const root = document.getElementById("app");
if (!root) {
  throw new Error("Missing #app mount node");
}

const app = new App(root);
void app.start();

if ("serviceWorker" in navigator && import.meta.env.PROD) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").catch(() => {
      // Service worker registration is optional in non-HTTPS local dev
    });
  });
}
