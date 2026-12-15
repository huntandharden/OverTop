/* Applies data-st="prop:value;..." through the CSSOM. The CSP forbids inline style attributes
   (style-src 'self' without unsafe-inline), so injected markup cannot restyle or overlay the
   page; this shim re-applies only an allow-list of layout/colour properties and refuses
   values that could load resources or escape the declaration. */
(() => {
  const PROPS = new Set(["width", "padding", "display", "flex", "color", "gap", "border-radius", "overflow", "opacity", "border",
    "align-items", "flex-direction", "background", "font-size", "margin-top", "font-weight", "margin", "flex-wrap", "border-bottom",
    "justify-content", "margin-bottom", "margin-left", "height", "cursor", "max-height", "grid-column", "border-right", "line-height",
    "text-align", "align-self", "min-width", "text-decoration", "font-family", "white-space", "text-overflow", "min-height", "max-width"]);
  // Only characters needed for lengths, colours, var(), calc(), keywords and font lists.
  const VALUE = /^[#%\w\s.,()\-+*\/'"]*$/;
  const BAD = /url\s*\(|image-set|expression|@|\\|javascript:/i;

  function apply(el) {
    const src = el.getAttribute("data-st");
    if (src == null) return;
    for (const decl of src.split(";")) {
      const i = decl.indexOf(":");
      if (i < 1) continue;
      const prop = decl.slice(0, i).trim().toLowerCase();
      const val = decl.slice(i + 1).trim();
      if (!PROPS.has(prop) || !VALUE.test(val) || BAD.test(val)) continue;
      el.style.setProperty(prop, val);
    }
  }
  function scan(node) {
    if (node.nodeType !== 1) return;
    if (node.hasAttribute("data-st")) apply(node);
    for (const el of node.querySelectorAll("[data-st]")) apply(el);
  }
  scan(document.documentElement);
  new MutationObserver(muts => {
    for (const m of muts) {
      if (m.type === "attributes") apply(m.target);
      else for (const n of m.addedNodes) scan(n);
    }
  }).observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ["data-st"] });
  window.__overtopStyleAllowed = (prop, val) => PROPS.has(prop) && VALUE.test(val) && !BAD.test(val); // self-test hook
})();
