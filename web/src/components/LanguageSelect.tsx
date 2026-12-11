import { useId } from "react";
import { detectLanguage, LANGUAGES, savedLanguage, setLanguage, useI18n, type Language } from "../i18n";

const AUTO = "auto";

/**
 * The language of the web UI: the browser's language, or a fixed choice saved in this browser
 * (localStorage; it is not a secret). Shown in the footer of every screen.
 */
export function LanguageSelect() {
  const { t } = useI18n();
  const id = useId();
  const saved = savedLanguage();
  const name = (language: Language) => t(`language.name.${language}`);
  return (
    <span className="language-select">
      <label htmlFor={id}>{t("language.label")}</label>{" "}
      <select
        id={id}
        className="input"
        value={saved ?? AUTO}
        onChange={(e) => setLanguage(e.target.value === AUTO ? null : (e.target.value as Language))}
      >
        <option value={AUTO}>{t("language.auto", { language: name(detectLanguage()) })}</option>
        {LANGUAGES.map((language) => (
          <option key={language} value={language} lang={language}>
            {name(language)}
          </option>
        ))}
      </select>
    </span>
  );
}
