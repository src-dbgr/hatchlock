import axe from "axe-core";

/**
 * Runs axe-core (WCAG 2.0–2.2 A/AA rules) over the document. Colour contrast is left out: jsdom
 * loads no style sheets and does no layout. The theme colours are checked from the design tokens
 * instead (contrast.test.ts).
 */
export async function axeViolations(root: Element = document.body): Promise<string[]> {
  const result = await axe.run(root, {
    runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa", "best-practice"] },
    rules: {
      "color-contrast": { enabled: false },
      // jsdom has no layout: the page never scrolls, and region checks see the test container.
      "scrollable-region-focusable": { enabled: false },
    },
    resultTypes: ["violations"],
  });
  return result.violations.flatMap((v) => v.nodes.map((n) => `${v.id} (${v.impact}): ${n.target.join(" ")} – ${n.failureSummary?.replace(/\s+/g, " ") ?? ""}`));
}
