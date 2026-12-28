import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { initLanguage } from "./i18n";
import "./styles/base.css";
import "./styles/app.css";
import "./styles/entries.css";

// A German page sets up its catalog first (part of this script), so it does not flash English.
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
