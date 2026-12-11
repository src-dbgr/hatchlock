import type { ReactNode } from "react";
import { Brand } from "../components/Brand";
import { useI18n } from "../i18n";

interface MessageScreenProps {
  title: string;
  children?: ReactNode;
  tone?: "info" | "error";
  icon?: ReactNode;
}

/** Full-page message: no token, session invalid, shut down, closed. */
export function MessageScreen({ title, children, tone = "info", icon }: MessageScreenProps) {
  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
      </div>
      <section className={`card auth-card message-card message-${tone}`} aria-labelledby="message-title">
        {icon ? <div className="message-icon">{icon}</div> : null}
        <h1 id="message-title">{title}</h1>
        {children}
      </section>
    </main>
  );
}

export function LoadingScreen() {
  const { t } = useI18n();
  return (
    <main className="auth-page" aria-busy="true">
      <div className="auth-brand">
        <Brand />
      </div>
      <p className="loading-line">
        <span className="spinner" aria-hidden="true" /> {t("app.loading")}
      </p>
    </main>
  );
}
