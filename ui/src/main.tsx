import { ErrorBoundary } from "solid-js";
import { render } from "solid-js/web";
import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "@fontsource/ibm-plex-mono/latin-500.css";
import "@fontsource/ibm-plex-mono/latin-600.css";
import "./styles/icons.css";
import "./styles/tokens.css";
import "./styles/layout.css";
import "./styles/controls.css";
import "./styles/topology.css";
import "./styles/workbench.css";
import "./styles/modals.css";
import App from "./app";

render(() => (
  <ErrorBoundary fallback={(err) => (
    <div class="modalback show" role="alert">
      <div class="modal" style="max-width:440px;padding:24px;display:flex;flex-direction:column;gap:12px">
        <div class="mtitle">Something went wrong</div>
        <p class="dim" style="margin:0;font-size:13px;word-break:break-word">{err instanceof Error ? err.message : String(err)}</p>
        <div style="display:flex;justify-content:flex-end">
          <button class="tbtn primary" onClick={() => location.reload()}>Reload</button>
        </div>
      </div>
    </div>
  )}>
    <App />
  </ErrorBoundary>
), document.body);
