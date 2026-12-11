import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { initLanguage } from "./i18n";
import "./styles/base.css";
import "./styles/app.css";
import "./styles/entries.css";

// A German page waits briefly for its catalog (a chunk of its own), so it does not flash English first.
void initLanguage().then(() => {
  const root = document.getElementById("root");
  if (root) {
    createRoot(root).render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
  }
});
