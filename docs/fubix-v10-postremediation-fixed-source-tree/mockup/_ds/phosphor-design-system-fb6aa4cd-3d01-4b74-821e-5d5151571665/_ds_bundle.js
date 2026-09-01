/* @ds-bundle: {"format":4,"namespace":"PhosphorDesignSystem_fb6aa4","components":[{"name":"Badge","sourcePath":"components/core/Badge.jsx"},{"name":"Button","sourcePath":"components/core/Button.jsx"},{"name":"Icon","sourcePath":"components/core/Icon.jsx"},{"name":"IconButton","sourcePath":"components/core/IconButton.jsx"},{"name":"KeyHint","sourcePath":"components/core/KeyHint.jsx"},{"name":"Tag","sourcePath":"components/core/Tag.jsx"},{"name":"Dialog","sourcePath":"components/feedback/Dialog.jsx"},{"name":"Meter","sourcePath":"components/feedback/Meter.jsx"},{"name":"StatusDot","sourcePath":"components/feedback/StatusDot.jsx"},{"name":"Terminal","sourcePath":"components/feedback/Terminal.jsx"},{"name":"Toast","sourcePath":"components/feedback/Toast.jsx"},{"name":"Tooltip","sourcePath":"components/feedback/Tooltip.jsx"},{"name":"Checkbox","sourcePath":"components/forms/Checkbox.jsx"},{"name":"Field","sourcePath":"components/forms/Field.jsx"},{"name":"Input","sourcePath":"components/forms/Input.jsx"},{"name":"Radio","sourcePath":"components/forms/Radio.jsx"},{"name":"Select","sourcePath":"components/forms/Select.jsx"},{"name":"Switch","sourcePath":"components/forms/Switch.jsx"},{"name":"Panel","sourcePath":"components/layout/Panel.jsx"},{"name":"StatusBar","sourcePath":"components/layout/StatusBar.jsx"},{"name":"Table","sourcePath":"components/layout/Table.jsx"},{"name":"Tabs","sourcePath":"components/layout/Tabs.jsx"},{"name":"Toolbar","sourcePath":"components/layout/Toolbar.jsx"},{"name":"ToolbarSpacer","sourcePath":"components/layout/Toolbar.jsx"},{"name":"ToolbarSep","sourcePath":"components/layout/Toolbar.jsx"}],"sourceHashes":{"components/core/Badge.jsx":"fc1a3cb6d6d3","components/core/Button.jsx":"9d8cd66bd79a","components/core/Icon.jsx":"674ee128d820","components/core/IconButton.jsx":"7a3220b7f0b8","components/core/KeyHint.jsx":"4da9b2e07d92","components/core/Tag.jsx":"52708a034e61","components/core/icons.data.js":"7fb15fc72979","components/feedback/Dialog.jsx":"ab2acc768bfb","components/feedback/Meter.jsx":"e55c5e82d833","components/feedback/StatusDot.jsx":"3a6297d73d4b","components/feedback/Terminal.jsx":"a9f9fcba2c56","components/feedback/Toast.jsx":"c1dfc6abcb31","components/feedback/Tooltip.jsx":"567f7b9210ff","components/forms/Checkbox.jsx":"2098ffdf2de6","components/forms/Field.jsx":"25b8367cc7b1","components/forms/Input.jsx":"7f8b70a7fe1a","components/forms/Radio.jsx":"1a0d2c62690f","components/forms/Select.jsx":"f9ceae918f28","components/forms/Switch.jsx":"254a68fa723c","components/layout/Panel.jsx":"110afabd8b47","components/layout/StatusBar.jsx":"15e2310b6cf2","components/layout/Table.jsx":"d9fb45e30047","components/layout/Tabs.jsx":"acb9817e3828","components/layout/Toolbar.jsx":"87a4c512ac0b","ui_kits/console/App.jsx":"07f283882cb2","ui_kits/console/AuthScreen.jsx":"c91eaece84c4","ui_kits/console/RegistryScreen.jsx":"23ec7d152cef","ui_kits/console/SettingsScreen.jsx":"ef8e1c80baa7","ui_kits/console/WorkspaceScreen.jsx":"909377e7621d","ui_kits/console/data.jsx":"2ba628ae09c6","ui_kits/registry_site/DocsPage.jsx":"8a23f327d17b","ui_kits/registry_site/ModulePage.jsx":"31ab4c37e4bd","ui_kits/registry_site/RegistryIndex.jsx":"673ec3381cb2","ui_kits/registry_site/Site.jsx":"eb0d9499a7a7","ui_kits/registry_site/SiteChrome.jsx":"a34036e94a6f"},"inlinedExternals":[],"unexposedExports":[{"name":"lucideIcons","sourcePath":"components/core/icons.data.js"}]} */

(() => {

const __ds_ns = (window.PhosphorDesignSystem_fb6aa4 = window.PhosphorDesignSystem_fb6aa4 || {});

const __ds_scope = {};

(__ds_ns.__errors = __ds_ns.__errors || []);

// components/core/Badge.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Badge({
  tone = 'neutral',
  solid = false,
  children,
  className = '',
  ...rest
}) {
  const cls = ['ph-badge', 'ph-badge--' + tone, solid && 'ph-badge--solid', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("span", _extends({
    className: cls
  }, rest), children);
}
Object.assign(__ds_scope, { Badge });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Badge.jsx", error: String((e && e.message) || e) }); }

// components/core/KeyHint.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function KeyHint({
  keys = [],
  label,
  className = '',
  ...rest
}) {
  const list = Array.isArray(keys) ? keys : String(keys).split('+');
  return /*#__PURE__*/React.createElement("span", _extends({
    className: ['ph-keys', className].filter(Boolean).join(' ')
  }, rest), list.map((k, i) => /*#__PURE__*/React.createElement("kbd", {
    key: i,
    className: "ph-kbd"
  }, k)), label ? /*#__PURE__*/React.createElement("span", null, label) : null);
}
Object.assign(__ds_scope, { KeyHint });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/KeyHint.jsx", error: String((e && e.message) || e) }); }

// components/core/icons.data.js
try { (() => {
/* Lucide (ISC) glyphs, inlined as data-URI masks so Icon needs no network
   and renders in every capture pipeline. Regenerate from assets/icons/*.svg. */
const lucideIcons = {
  'activity': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-activity%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M22%2012h-2.48a2%202%200%200%200-1.93%201.46l-2.35%208.36a.25.25%200%200%201-.48%200L9.24%202.18a.25.25%200%200%200-.48%200l-2.35%208.36A2%202%200%200%201%204.49%2012H2%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'arrow-right': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-arrow-right%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M5%2012h14%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22m12%205%207%207-7%207%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'at-sign': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-at-sign%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Ccircle%20cx%3D%2212%22%20cy%3D%2212%22%20r%3D%224%22%3E%3C%2Fcircle%3E%20%3Cpath%20d%3D%22M16%208v5a3%203%200%200%200%206%200v-1a10%2010%200%201%200-4%208%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'check': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-check%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M20%206%209%2017l-5-5%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'chevron-down': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-chevron-down%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22m6%209%206%206%206-6%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'chevron-right': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-chevron-right%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22m9%2018%206-6-6-6%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'clock': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-clock%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M12%206v6l4%202%22%3E%3C%2Fpath%3E%20%3Ccircle%20cx%3D%2212%22%20cy%3D%2212%22%20r%3D%2210%22%3E%3C%2Fcircle%3E%20%3C%2Fsvg%3E',
  'copy': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-copy%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Crect%20width%3D%2214%22%20height%3D%2214%22%20x%3D%228%22%20y%3D%228%22%20rx%3D%222%22%20ry%3D%222%22%3E%3C%2Frect%3E%20%3Cpath%20d%3D%22M4%2016c-1.1%200-2-.9-2-2V4c0-1.1.9-2%202-2h10c1.1%200%202%20.9%202%202%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'database': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-database%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cellipse%20cx%3D%2212%22%20cy%3D%225%22%20rx%3D%229%22%20ry%3D%223%22%3E%3C%2Fellipse%3E%20%3Cpath%20d%3D%22M3%205V19A9%203%200%200%200%2021%2019V5%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M3%2012A9%203%200%200%200%2021%2012%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'download': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-download%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M12%2015V3%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M21%2015v4a2%202%200%200%201-2%202H5a2%202%200%200%201-2-2v-4%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22m7%2010%205%205%205-5%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'external-link': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-external-link%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M15%203h6v6%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M10%2014%2021%203%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M18%2013v6a2%202%200%200%201-2%202H5a2%202%200%200%201-2-2V8a2%202%200%200%201%202-2h6%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'file-text': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-file-text%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M15%202H6a2%202%200%200%200-2%202v16a2%202%200%200%200%202%202h12a2%202%200%200%200%202-2V7Z%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M14%202v4a2%202%200%200%200%202%202h4%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M10%209H8%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M16%2013H8%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M16%2017H8%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'filter': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-filter%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M10%2020a1%201%200%200%200%20.553.895l2%201A1%201%200%200%200%2014%2021v-7a2%202%200%200%201%20.517-1.341L21.74%204.67A1%201%200%200%200%2021%203H3a1%201%200%200%200-.742%201.67l7.225%207.989A2%202%200%200%201%2010%2014z%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'flag': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-flag%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M4%2022V4a1%201%200%200%201%20.4-.8A6%206%200%200%201%208%202c3%200%205%202%207.333%202q2%200%203.067-.8A1%201%200%200%201%2020%204v10a1%201%200%200%201-.4.8A6%206%200%200%201%2016%2016c-3%200-5-2-8-2a6%206%200%200%200-4%201.528%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'git-branch': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-git-branch%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cline%20x1%3D%226%22%20x2%3D%226%22%20y1%3D%223%22%20y2%3D%2215%22%3E%3C%2Fline%3E%20%3Ccircle%20cx%3D%2218%22%20cy%3D%226%22%20r%3D%223%22%3E%3C%2Fcircle%3E%20%3Ccircle%20cx%3D%226%22%20cy%3D%2218%22%20r%3D%223%22%3E%3C%2Fcircle%3E%20%3Cpath%20d%3D%22M18%209a9%209%200%200%201-9%209%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'github': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-github%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M15%2022v-4a4.8%204.8%200%200%200-1-3.5c3%200%206-2%206-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35%200-3.5%200%200-1%200-3%201.5-2.64-.5-5.36-.5-8%200C6%202%205%202%205%202c-.3%201.15-.3%202.35%200%203.5A5.403%205.403%200%200%200%204%209c0%203.5%203%205.5%206%205.5-.39.49-.68%201.05-.85%201.65-.17.6-.22%201.23-.15%201.85v4%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M9%2018c-4.51%202-5-2-7-2%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'globe': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-globe%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Ccircle%20cx%3D%2212%22%20cy%3D%2212%22%20r%3D%2210%22%3E%3C%2Fcircle%3E%20%3Cpath%20d%3D%22M12%202a14.5%2014.5%200%200%200%200%2020%2014.5%2014.5%200%200%200%200-20%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M2%2012h20%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'hash': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-hash%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cline%20x1%3D%224%22%20x2%3D%2220%22%20y1%3D%229%22%20y2%3D%229%22%3E%3C%2Fline%3E%20%3Cline%20x1%3D%224%22%20x2%3D%2220%22%20y1%3D%2215%22%20y2%3D%2215%22%3E%3C%2Fline%3E%20%3Cline%20x1%3D%2210%22%20x2%3D%228%22%20y1%3D%223%22%20y2%3D%2221%22%3E%3C%2Fline%3E%20%3Cline%20x1%3D%2216%22%20x2%3D%2214%22%20y1%3D%223%22%20y2%3D%2221%22%3E%3C%2Fline%3E%20%3C%2Fsvg%3E',
  'key': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-key%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22m15.5%207.5%202.3%202.3a1%201%200%200%200%201.4%200l2.1-2.1a1%201%200%200%200%200-1.4L19%204%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22m21%202-9.6%209.6%22%3E%3C%2Fpath%3E%20%3Ccircle%20cx%3D%227.5%22%20cy%3D%2215.5%22%20r%3D%225.5%22%3E%3C%2Fcircle%3E%20%3C%2Fsvg%3E',
  'layout-dashboard': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-layout-dashboard%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Crect%20width%3D%227%22%20height%3D%229%22%20x%3D%223%22%20y%3D%223%22%20rx%3D%221%22%3E%3C%2Frect%3E%20%3Crect%20width%3D%227%22%20height%3D%225%22%20x%3D%2214%22%20y%3D%223%22%20rx%3D%221%22%3E%3C%2Frect%3E%20%3Crect%20width%3D%227%22%20height%3D%229%22%20x%3D%2214%22%20y%3D%2212%22%20rx%3D%221%22%3E%3C%2Frect%3E%20%3Crect%20width%3D%227%22%20height%3D%225%22%20x%3D%223%22%20y%3D%2216%22%20rx%3D%221%22%3E%3C%2Frect%3E%20%3C%2Fsvg%3E',
  'list': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-list%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M3%205h.01%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M3%2012h.01%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M3%2019h.01%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M8%205h13%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M8%2012h13%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M8%2019h13%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'lock': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-lock%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Crect%20width%3D%2218%22%20height%3D%2211%22%20x%3D%223%22%20y%3D%2211%22%20rx%3D%222%22%20ry%3D%222%22%3E%3C%2Frect%3E%20%3Cpath%20d%3D%22M7%2011V7a5%205%200%200%201%2010%200v4%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'more-horizontal': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-more-horizontal%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Ccircle%20cx%3D%2212%22%20cy%3D%2212%22%20r%3D%221%22%3E%3C%2Fcircle%3E%20%3Ccircle%20cx%3D%2219%22%20cy%3D%2212%22%20r%3D%221%22%3E%3C%2Fcircle%3E%20%3Ccircle%20cx%3D%225%22%20cy%3D%2212%22%20r%3D%221%22%3E%3C%2Fcircle%3E%20%3C%2Fsvg%3E',
  'package': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-package%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M11%2021.73a2%202%200%200%200%202%200l7-4A2%202%200%200%200%2021%2016V8a2%202%200%200%200-1-1.73l-7-4a2%202%200%200%200-2%200l-7%204A2%202%200%200%200%203%208v8a2%202%200%200%200%201%201.73z%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M12%2022V12%22%3E%3C%2Fpath%3E%20%3Cpolyline%20points%3D%223.29%207%2012%2012%2020.71%207%22%3E%3C%2Fpolyline%3E%20%3Cpath%20d%3D%22m7.5%204.27%209%205.15%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'play': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-play%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M5%205a2%202%200%200%201%203.008-1.728l11.997%206.998a2%202%200%200%201%20.003%203.458l-12%207A2%202%200%200%201%205%2019z%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'plus': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-plus%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M5%2012h14%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M12%205v14%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'power': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-power%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M12%202v10%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M18.4%206.6a9%209%200%201%201-12.77.04%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'refresh-cw': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-refresh-cw%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M3%2012a9%209%200%200%201%209-9%209.75%209.75%200%200%201%206.74%202.74L21%208%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M21%203v5h-5%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M21%2012a9%209%200%200%201-9%209%209.75%209.75%200%200%201-6.74-2.74L3%2016%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M8%2016H3v5%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'save': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-save%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M15.2%203a2%202%200%200%201%201.4.6l3.8%203.8a2%202%200%200%201%20.6%201.4V19a2%202%200%200%201-2%202H5a2%202%200%200%201-2-2V5a2%202%200%200%201%202-2z%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M17%2021v-7a1%201%200%200%200-1-1H8a1%201%200%200%200-1%201v7%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M7%203v4a1%201%200%200%200%201%201h7%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'search': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-search%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22m21%2021-4.34-4.34%22%3E%3C%2Fpath%3E%20%3Ccircle%20cx%3D%2211%22%20cy%3D%2211%22%20r%3D%228%22%3E%3C%2Fcircle%3E%20%3C%2Fsvg%3E',
  'server': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-server%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Crect%20width%3D%2220%22%20height%3D%228%22%20x%3D%222%22%20y%3D%222%22%20rx%3D%222%22%20ry%3D%222%22%3E%3C%2Frect%3E%20%3Crect%20width%3D%2220%22%20height%3D%228%22%20x%3D%222%22%20y%3D%2214%22%20rx%3D%222%22%20ry%3D%222%22%3E%3C%2Frect%3E%20%3Cline%20x1%3D%226%22%20x2%3D%226.01%22%20y1%3D%226%22%20y2%3D%226%22%3E%3C%2Fline%3E%20%3Cline%20x1%3D%226%22%20x2%3D%226.01%22%20y1%3D%2218%22%20y2%3D%2218%22%3E%3C%2Fline%3E%20%3C%2Fsvg%3E',
  'settings': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-settings%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M9.671%204.136a2.34%202.34%200%200%201%204.659%200%202.34%202.34%200%200%200%203.319%201.915%202.34%202.34%200%200%201%202.33%204.033%202.34%202.34%200%200%200%200%203.831%202.34%202.34%200%200%201-2.33%204.033%202.34%202.34%200%200%200-3.319%201.915%202.34%202.34%200%200%201-4.659%200%202.34%202.34%200%200%200-3.32-1.915%202.34%202.34%200%200%201-2.33-4.033%202.34%202.34%200%200%200%200-3.831A2.34%202.34%200%200%201%206.35%206.051a2.34%202.34%200%200%200%203.319-1.915%22%3E%3C%2Fpath%3E%20%3Ccircle%20cx%3D%2212%22%20cy%3D%2212%22%20r%3D%223%22%3E%3C%2Fcircle%3E%20%3C%2Fsvg%3E',
  'share-2': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-share-2%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Ccircle%20cx%3D%2218%22%20cy%3D%225%22%20r%3D%223%22%3E%3C%2Fcircle%3E%20%3Ccircle%20cx%3D%226%22%20cy%3D%2212%22%20r%3D%223%22%3E%3C%2Fcircle%3E%20%3Ccircle%20cx%3D%2218%22%20cy%3D%2219%22%20r%3D%223%22%3E%3C%2Fcircle%3E%20%3Cline%20x1%3D%228.59%22%20x2%3D%2215.42%22%20y1%3D%2213.51%22%20y2%3D%2217.49%22%3E%3C%2Fline%3E%20%3Cline%20x1%3D%2215.41%22%20x2%3D%228.59%22%20y1%3D%226.51%22%20y2%3D%2210.49%22%3E%3C%2Fline%3E%20%3C%2Fsvg%3E',
  'shield': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-shield%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M20%2013c0%205-3.5%207.5-7.66%208.95a1%201%200%200%201-.67-.01C7.5%2020.5%204%2018%204%2013V6a1%201%200%200%201%201-1c2%200%204.5-1.2%206.24-2.72a1.17%201.17%200%200%201%201.52%200C14.51%203.81%2017%205%2019%205a1%201%200%200%201%201%201z%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'terminal': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-terminal%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M12%2019h8%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22m4%2017%206-6-6-6%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'trash-2': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-trash-2%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M10%2011v6%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M14%2011v6%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M19%206v14a2%202%200%200%201-2%202H7a2%202%200%200%201-2-2V6%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M3%206h18%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M8%206V4a2%202%200%200%201%202-2h4a2%202%200%200%201%202%202v2%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'upload': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-upload%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M12%203v12%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22m17%208-5-5-5%205%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M21%2015v4a2%202%200%200%201-2%202H5a2%202%200%200%201-2-2v-4%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'users': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-users%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M16%2021v-2a4%204%200%200%200-4-4H6a4%204%200%200%200-4%204v2%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M16%203.128a4%204%200%200%201%200%207.744%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22M22%2021v-2a4%204%200%200%200-3-3.87%22%3E%3C%2Fpath%3E%20%3Ccircle%20cx%3D%229%22%20cy%3D%227%22%20r%3D%224%22%3E%3C%2Fcircle%3E%20%3C%2Fsvg%3E',
  'x': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-x%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M18%206%206%2018%22%3E%3C%2Fpath%3E%20%3Cpath%20d%3D%22m6%206%2012%2012%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E',
  'zap': 'data:image/svg+xml,%3Csvg%20class%3D%22lucide%20lucide-zap%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2224%22%20height%3D%2224%22%20viewBox%3D%220%200%2024%2024%22%20fill%3D%22none%22%20stroke%3D%22currentColor%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%3E%20%3Cpath%20d%3D%22M4%2014a1%201%200%200%201-.78-1.63l9.9-10.2a.5.5%200%200%201%20.86.46l-1.92%206.02A1%201%200%200%200%2013%2010h7a1%201%200%200%201%20.78%201.63l-9.9%2010.2a.5.5%200%200%201-.86-.46l1.92-6.02A1%201%200%200%200%2011%2014z%22%3E%3C%2Fpath%3E%20%3C%2Fsvg%3E'
};
Object.assign(__ds_scope, { lucideIcons });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/icons.data.js", error: String((e && e.message) || e) }); }

// components/core/Icon.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
const CDN = 'https://unpkg.com/lucide-static@0.544.0/icons/';

/* Lucide glyphs (ISC). The 40 icons used across this system are inlined as
   data-URI masks (see icons.data.js, generated from assets/icons/*.svg) so they
   need no network and survive any capture pipeline. Anything else falls back to
   the Lucide CDN — vendor it into assets/icons/ and regenerate to make it local. */
function Icon({
  name,
  size = 16,
  strokeless = false,
  className = '',
  style = {},
  ...rest
}) {
  const src = __ds_scope.lucideIcons[name] || CDN + name + '.svg';
  const url = 'url("' + src + '")';
  return /*#__PURE__*/React.createElement("span", _extends({
    className: ['ph-icon', className].filter(Boolean).join(' '),
    role: "img",
    "aria-hidden": rest['aria-label'] ? undefined : true,
    style: {
      width: size,
      height: size,
      WebkitMaskImage: url,
      maskImage: url,
      ...style
    }
  }, rest));
}
Object.assign(__ds_scope, { Icon });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Icon.jsx", error: String((e && e.message) || e) }); }

// components/core/Button.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Button({
  variant = 'default',
  size = 'md',
  icon,
  iconRight,
  block = false,
  disabled = false,
  children,
  className = '',
  ...rest
}) {
  const cls = ['ph-btn', variant !== 'default' && 'ph-btn--' + variant, size !== 'md' && 'ph-btn--' + size, block && 'ph-btn--block', className].filter(Boolean).join(' ');
  const gi = size === 'sm' ? 13 : 15;
  return /*#__PURE__*/React.createElement("button", _extends({
    type: "button",
    className: cls,
    disabled: disabled
  }, rest), icon ? /*#__PURE__*/React.createElement(__ds_scope.Icon, {
    name: icon,
    size: gi
  }) : null, children, iconRight ? /*#__PURE__*/React.createElement(__ds_scope.Icon, {
    name: iconRight,
    size: gi
  }) : null);
}
Object.assign(__ds_scope, { Button });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Button.jsx", error: String((e && e.message) || e) }); }

// components/core/IconButton.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function IconButton({
  icon,
  label,
  variant = 'default',
  size = 'md',
  active = false,
  disabled = false,
  className = '',
  ...rest
}) {
  const cls = ['ph-iconbtn', variant !== 'default' && 'ph-iconbtn--' + variant, size === 'sm' && 'ph-iconbtn--sm', active && 'ph-iconbtn--active', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("button", _extends({
    type: "button",
    className: cls,
    "aria-label": label,
    "aria-pressed": active || undefined,
    disabled: disabled
  }, rest), /*#__PURE__*/React.createElement(__ds_scope.Icon, {
    name: icon,
    size: size === 'sm' ? 13 : 16
  }));
}
Object.assign(__ds_scope, { IconButton });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/IconButton.jsx", error: String((e && e.message) || e) }); }

// components/core/Tag.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Tag({
  icon,
  onRemove,
  children,
  className = '',
  ...rest
}) {
  const cls = ['ph-tag', onRemove && 'ph-tag--removable', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("span", _extends({
    className: cls
  }, rest), icon ? /*#__PURE__*/React.createElement(__ds_scope.Icon, {
    name: icon,
    size: 12
  }) : null, children, onRemove ? /*#__PURE__*/React.createElement("button", {
    type: "button",
    className: "ph-tag__x",
    "aria-label": "remove",
    onClick: onRemove
  }, "\xD7") : null);
}
Object.assign(__ds_scope, { Tag });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Tag.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Dialog.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Dialog({
  open = true,
  title,
  onClose,
  footer,
  width,
  children,
  className = '',
  ...rest
}) {
  if (!open) return null;
  return /*#__PURE__*/React.createElement("div", {
    className: "ph-overlay",
    role: "presentation",
    onClick: onClose
  }, /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-dialog', className].filter(Boolean).join(' '),
    role: "dialog",
    "aria-modal": "true",
    style: width ? {
      maxWidth: width
    } : undefined,
    onClick: e => e.stopPropagation()
  }, rest), /*#__PURE__*/React.createElement("header", {
    className: "ph-dialog__head"
  }, /*#__PURE__*/React.createElement("span", {
    className: "ph-dialog__title"
  }, title), onClose ? /*#__PURE__*/React.createElement(__ds_scope.IconButton, {
    icon: "x",
    label: "close",
    variant: "ghost",
    size: "sm",
    onClick: onClose
  }) : null), /*#__PURE__*/React.createElement("div", {
    className: "ph-dialog__body"
  }, children), footer ? /*#__PURE__*/React.createElement("div", {
    className: "ph-dialog__foot"
  }, footer) : null));
}
Object.assign(__ds_scope, { Dialog });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Dialog.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Meter.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Meter({
  value = 0,
  max = 100,
  label,
  showValue = true,
  ascii = false,
  width,
  className = '',
  ...rest
}) {
  const pct = Math.max(0, Math.min(100, value / max * 100));
  if (ascii) {
    const cells = 20;
    const on = Math.round(pct / 100 * cells);
    return /*#__PURE__*/React.createElement("span", _extends({
      className: ['ph-meter--ascii', className].filter(Boolean).join(' ')
    }, rest), '\u2588'.repeat(on) + '\u2591'.repeat(cells - on), showValue ? /*#__PURE__*/React.createElement("span", {
      style: {
        color: 'var(--text-muted)',
        marginLeft: 'var(--sp-3)'
      }
    }, Math.round(pct), "%") : null);
  }
  return /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-meter', className].filter(Boolean).join(' '),
    style: width ? {
      width
    } : undefined
  }, rest), label || showValue ? /*#__PURE__*/React.createElement("div", {
    className: "ph-meter__head"
  }, /*#__PURE__*/React.createElement("span", null, label), showValue ? /*#__PURE__*/React.createElement("span", null, Math.round(pct), "%") : null) : null, /*#__PURE__*/React.createElement("div", {
    className: "ph-meter__track",
    role: "progressbar",
    "aria-valuenow": value,
    "aria-valuemax": max
  }, /*#__PURE__*/React.createElement("div", {
    className: "ph-meter__fill",
    style: {
      width: pct + '%'
    }
  })));
}
Object.assign(__ds_scope, { Meter });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Meter.jsx", error: String((e && e.message) || e) }); }

// components/feedback/StatusDot.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function StatusDot({
  tone = 'idle',
  live = false,
  label,
  className = '',
  ...rest
}) {
  const cls = ['ph-status', 'ph-status--' + tone, live && 'ph-status--live', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("span", _extends({
    className: cls
  }, rest), /*#__PURE__*/React.createElement("span", {
    className: "ph-status__dot"
  }), label ? /*#__PURE__*/React.createElement("span", null, label) : null);
}
Object.assign(__ds_scope, { StatusDot });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/StatusDot.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Terminal.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
const GLYPH = {
  ok: '[+]',
  warn: '[!]',
  err: '[-]',
  info: '[*]',
  cmd: '$'
};
function Terminal({
  lines = [],
  prompt,
  cursor = true,
  height,
  className = '',
  ...rest
}) {
  return /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-term', className].filter(Boolean).join(' '),
    style: height ? {
      height
    } : undefined
  }, rest), lines.map((l, i) => {
    const line = typeof l === 'string' ? {
      text: l,
      tone: 'plain'
    } : l;
    return /*#__PURE__*/React.createElement("div", {
      key: i,
      className: ['ph-term__line', line.tone && line.tone !== 'plain' && 'ph-term__line--' + line.tone].filter(Boolean).join(' ')
    }, GLYPH[line.tone] ? /*#__PURE__*/React.createElement("span", {
      className: "ph-term__glyph"
    }, GLYPH[line.tone], " ") : null, line.text);
  }), prompt != null ? /*#__PURE__*/React.createElement("div", {
    className: "ph-term__line"
  }, /*#__PURE__*/React.createElement("span", {
    className: "ph-term__glyph"
  }, "$ "), prompt, cursor ? /*#__PURE__*/React.createElement("span", {
    className: "ph-term__cursor"
  }) : null) : null);
}
Object.assign(__ds_scope, { Terminal });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Terminal.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Toast.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
const GLYPH = {
  ok: '[+]',
  warn: '[!]',
  err: '[-]',
  info: '[*]'
};
function Toast({
  tone = 'info',
  title,
  children,
  onClose,
  className = '',
  ...rest
}) {
  return /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-toast', 'ph-toast--' + tone, className].filter(Boolean).join(' '),
    role: "status"
  }, rest), /*#__PURE__*/React.createElement("span", {
    className: "ph-toast__glyph",
    style: {
      color: tone === 'ok' ? 'var(--sig-ok)' : tone === 'warn' ? 'var(--sig-warn)' : tone === 'err' ? 'var(--sig-err)' : 'var(--sig-info)'
    }
  }, GLYPH[tone]), /*#__PURE__*/React.createElement("div", {
    className: "ph-toast__body"
  }, title ? /*#__PURE__*/React.createElement("div", {
    className: "ph-toast__title"
  }, title) : null, children), onClose ? /*#__PURE__*/React.createElement("button", {
    type: "button",
    className: "ph-tag__x",
    "aria-label": "dismiss",
    onClick: onClose
  }, "\xD7") : null);
}
Object.assign(__ds_scope, { Toast });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Toast.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Tooltip.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Tooltip({
  label,
  side = 'top',
  children,
  className = '',
  ...rest
}) {
  const [open, setOpen] = React.useState(false);
  return /*#__PURE__*/React.createElement("span", _extends({
    className: ['ph-tipwrap', className].filter(Boolean).join(' '),
    onMouseEnter: () => setOpen(true),
    onMouseLeave: () => setOpen(false),
    onFocus: () => setOpen(true),
    onBlur: () => setOpen(false)
  }, rest), children, open ? /*#__PURE__*/React.createElement("span", {
    className: 'ph-tip ph-tip--' + side,
    role: "tooltip"
  }, label) : null);
}
Object.assign(__ds_scope, { Tooltip });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Tooltip.jsx", error: String((e && e.message) || e) }); }

// components/forms/Checkbox.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Checkbox({
  checked = false,
  disabled = false,
  label,
  onChange,
  className = '',
  ...rest
}) {
  const cls = ['ph-check', checked && 'ph-check--on', disabled && 'ph-check--disabled', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("label", _extends({
    className: cls
  }, rest), /*#__PURE__*/React.createElement("input", {
    type: "checkbox",
    checked: checked,
    disabled: disabled,
    onChange: onChange,
    style: {
      position: 'absolute',
      opacity: 0,
      width: 1,
      height: 1
    }
  }), /*#__PURE__*/React.createElement("span", {
    className: "ph-check__box",
    "aria-hidden": "true"
  }, checked ? '\u2715' : ''), label ? /*#__PURE__*/React.createElement("span", {
    className: "ph-check__label"
  }, label) : null);
}
Object.assign(__ds_scope, { Checkbox });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Checkbox.jsx", error: String((e && e.message) || e) }); }

// components/forms/Field.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Field({
  label,
  hint,
  error,
  htmlFor,
  children,
  className = '',
  ...rest
}) {
  return /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-field', className].filter(Boolean).join(' ')
  }, rest), label ? /*#__PURE__*/React.createElement("label", {
    className: "ph-label",
    htmlFor: htmlFor
  }, label) : null, children, error ? /*#__PURE__*/React.createElement("span", {
    className: "ph-hint ph-hint--err"
  }, error) : hint ? /*#__PURE__*/React.createElement("span", {
    className: "ph-hint"
  }, hint) : null);
}
Object.assign(__ds_scope, { Field });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Field.jsx", error: String((e && e.message) || e) }); }

// components/forms/Input.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Input({
  prefix,
  suffix,
  icon,
  invalid = false,
  textarea = false,
  className = '',
  ...rest
}) {
  const base = ['ph-input', invalid && 'ph-input--invalid', textarea && 'ph-input--textarea', className].filter(Boolean).join(' ');
  if (textarea) return /*#__PURE__*/React.createElement("textarea", _extends({
    className: base
  }, rest));
  if (prefix || suffix || icon) {
    return /*#__PURE__*/React.createElement("span", {
      className: ['ph-inputwrap', invalid && 'ph-input--invalid'].filter(Boolean).join(' ')
    }, icon ? /*#__PURE__*/React.createElement("span", {
      className: "ph-inputwrap__affix"
    }, /*#__PURE__*/React.createElement(__ds_scope.Icon, {
      name: icon,
      size: 14
    })) : null, prefix ? /*#__PURE__*/React.createElement("span", {
      className: "ph-inputwrap__affix"
    }, prefix) : null, /*#__PURE__*/React.createElement("input", _extends({
      className: base
    }, rest)), suffix ? /*#__PURE__*/React.createElement("span", {
      className: "ph-inputwrap__affix"
    }, suffix) : null);
  }
  return /*#__PURE__*/React.createElement("input", _extends({
    className: base
  }, rest));
}
Object.assign(__ds_scope, { Input });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Input.jsx", error: String((e && e.message) || e) }); }

// components/forms/Radio.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Radio({
  checked = false,
  disabled = false,
  label,
  name,
  value,
  onChange,
  className = '',
  ...rest
}) {
  const cls = ['ph-check', 'ph-check--radio', checked && 'ph-check--on', disabled && 'ph-check--disabled', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("label", _extends({
    className: cls
  }, rest), /*#__PURE__*/React.createElement("input", {
    type: "radio",
    name: name,
    value: value,
    checked: checked,
    disabled: disabled,
    onChange: onChange,
    style: {
      position: 'absolute',
      opacity: 0,
      width: 1,
      height: 1
    }
  }), /*#__PURE__*/React.createElement("span", {
    className: "ph-check__box",
    "aria-hidden": "true"
  }, checked ? '\u25A0' : ''), label ? /*#__PURE__*/React.createElement("span", {
    className: "ph-check__label"
  }, label) : null);
}
Object.assign(__ds_scope, { Radio });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Radio.jsx", error: String((e && e.message) || e) }); }

// components/forms/Select.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Select({
  options = [],
  invalid = false,
  className = '',
  ...rest
}) {
  return /*#__PURE__*/React.createElement("span", {
    className: "ph-selectwrap"
  }, /*#__PURE__*/React.createElement("select", _extends({
    className: ['ph-input', 'ph-select', invalid && 'ph-input--invalid', className].filter(Boolean).join(' ')
  }, rest), options.map(o => {
    const opt = typeof o === 'string' ? {
      value: o,
      label: o
    } : o;
    return /*#__PURE__*/React.createElement("option", {
      key: opt.value,
      value: opt.value
    }, opt.label);
  })), /*#__PURE__*/React.createElement("span", {
    className: "ph-selectwrap__caret",
    "aria-hidden": "true"
  }, "\u25BE"));
}
Object.assign(__ds_scope, { Select });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Select.jsx", error: String((e && e.message) || e) }); }

// components/forms/Switch.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Switch({
  checked = false,
  disabled = false,
  label,
  onChange,
  className = '',
  ...rest
}) {
  const cls = ['ph-switch', checked && 'ph-switch--on', disabled && 'ph-switch--disabled', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("label", _extends({
    className: cls
  }, rest), /*#__PURE__*/React.createElement("input", {
    type: "checkbox",
    role: "switch",
    checked: checked,
    disabled: disabled,
    onChange: onChange,
    style: {
      position: 'absolute',
      opacity: 0,
      width: 1,
      height: 1
    }
  }), /*#__PURE__*/React.createElement("span", {
    className: "ph-switch__track",
    "aria-hidden": "true"
  }, /*#__PURE__*/React.createElement("span", {
    className: "ph-switch__knob"
  })), label ? /*#__PURE__*/React.createElement("span", null, label) : null);
}
Object.assign(__ds_scope, { Switch });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Switch.jsx", error: String((e && e.message) || e) }); }

// components/layout/Panel.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Panel({
  title,
  actions,
  meta,
  footer,
  tone = 'panel',
  raised = false,
  flush = false,
  children,
  className = '',
  ...rest
}) {
  const cls = ['ph-panel', tone === 'inset' && 'ph-panel--inset', raised && 'ph-panel--raised', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("section", _extends({
    className: cls
  }, rest), title || actions ? /*#__PURE__*/React.createElement("header", {
    className: "ph-panel__head"
  }, /*#__PURE__*/React.createElement("span", {
    className: "ph-panel__title"
  }, title, meta ? /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-disabled)'
    }
  }, meta) : null), actions ? /*#__PURE__*/React.createElement("span", {
    style: {
      display: 'flex',
      alignItems: 'center',
      gap: 'var(--sp-3)'
    }
  }, actions) : null) : null, /*#__PURE__*/React.createElement("div", {
    className: ['ph-panel__body', flush && 'ph-panel__body--flush'].filter(Boolean).join(' ')
  }, children), footer ? /*#__PURE__*/React.createElement("footer", {
    className: "ph-panel__foot"
  }, footer) : null);
}
Object.assign(__ds_scope, { Panel });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/layout/Panel.jsx", error: String((e && e.message) || e) }); }

// components/layout/StatusBar.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function StatusBar({
  items = [],
  className = '',
  ...rest
}) {
  return /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-statusbar', className].filter(Boolean).join(' ')
  }, rest), items.map((it, i) => it === 'spacer' ? /*#__PURE__*/React.createElement("span", {
    key: i,
    className: "ph-statusbar__item ph-statusbar__spacer"
  }) : /*#__PURE__*/React.createElement("span", {
    key: i,
    className: ['ph-statusbar__item', it.accent && 'ph-statusbar__item--accent'].filter(Boolean).join(' ')
  }, it.label || it)));
}
Object.assign(__ds_scope, { StatusBar });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/layout/StatusBar.jsx", error: String((e && e.message) || e) }); }

// components/layout/Table.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Table({
  columns = [],
  rows = [],
  selectedId,
  onSelect,
  compact = false,
  rowKey = 'id',
  empty = 'no rows',
  className = '',
  ...rest
}) {
  const cls = ['ph-table', compact && 'ph-table--compact', className].filter(Boolean).join(' ');
  return /*#__PURE__*/React.createElement("table", _extends({
    className: cls
  }, rest), /*#__PURE__*/React.createElement("thead", null, /*#__PURE__*/React.createElement("tr", null, columns.map(c => /*#__PURE__*/React.createElement("th", {
    key: c.key,
    className: c.align === 'right' ? 'ph-num' : undefined,
    style: c.width ? {
      width: c.width
    } : undefined
  }, c.label)))), /*#__PURE__*/React.createElement("tbody", null, rows.length === 0 ? /*#__PURE__*/React.createElement("tr", null, /*#__PURE__*/React.createElement("td", {
    colSpan: columns.length,
    style: {
      color: 'var(--text-disabled)'
    }
  }, empty)) : rows.map((r, i) => {
    const id = r[rowKey] != null ? r[rowKey] : i;
    return /*#__PURE__*/React.createElement("tr", {
      key: id,
      "aria-selected": selectedId === id ? 'true' : undefined,
      onClick: onSelect ? () => onSelect(id, r) : undefined,
      style: onSelect ? {
        cursor: 'pointer'
      } : undefined
    }, columns.map(c => /*#__PURE__*/React.createElement("td", {
      key: c.key,
      className: c.align === 'right' ? 'ph-num' : undefined
    }, c.render ? c.render(r) : r[c.key])));
  })));
}
Object.assign(__ds_scope, { Table });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/layout/Table.jsx", error: String((e && e.message) || e) }); }

// components/layout/Tabs.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Tabs({
  tabs = [],
  value,
  onChange,
  className = '',
  ...rest
}) {
  return /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-tabs', className].filter(Boolean).join(' '),
    role: "tablist"
  }, rest), tabs.map(t => {
    const tab = typeof t === 'string' ? {
      id: t,
      label: t
    } : t;
    const active = tab.id === value;
    return /*#__PURE__*/React.createElement("button", {
      key: tab.id,
      type: "button",
      role: "tab",
      "aria-selected": active,
      className: ['ph-tab', active && 'ph-tab--active'].filter(Boolean).join(' '),
      onClick: onChange ? () => onChange(tab.id) : undefined
    }, tab.label, tab.count != null ? /*#__PURE__*/React.createElement("span", {
      className: "ph-tab__count"
    }, tab.count) : null);
  }));
}
Object.assign(__ds_scope, { Tabs });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/layout/Tabs.jsx", error: String((e && e.message) || e) }); }

// components/layout/Toolbar.jsx
try { (() => {
function _extends() { return _extends = Object.assign ? Object.assign.bind() : function (n) { for (var e = 1; e < arguments.length; e++) { var t = arguments[e]; for (var r in t) ({}).hasOwnProperty.call(t, r) && (n[r] = t[r]); } return n; }, _extends.apply(null, arguments); }
function Toolbar({
  footer = false,
  children,
  className = '',
  ...rest
}) {
  return /*#__PURE__*/React.createElement("div", _extends({
    className: ['ph-toolbar', footer && 'ph-toolbar--footer', className].filter(Boolean).join(' ')
  }, rest), children);
}
function ToolbarSpacer() {
  return /*#__PURE__*/React.createElement("span", {
    className: "ph-toolbar__spacer"
  });
}
function ToolbarSep() {
  return /*#__PURE__*/React.createElement("span", {
    className: "ph-toolbar__sep"
  });
}
Object.assign(__ds_scope, { Toolbar, ToolbarSpacer, ToolbarSep });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/layout/Toolbar.jsx", error: String((e && e.message) || e) }); }

// ui_kits/console/App.jsx
try { (() => {
const {
  Icon,
  IconButton,
  Tooltip,
  StatusBar,
  Toast,
  Badge,
  KeyHint,
  Tag
} = window.PhosphorDesignSystem_fb6aa4;
const NAV = [{
  id: 'workspace',
  icon: 'layout-dashboard',
  label: 'workspace'
}, {
  id: 'registry',
  icon: 'package',
  label: 'registry'
}, {
  id: 'settings',
  icon: 'settings',
  label: 'settings'
}];
function ConsoleApp() {
  const [authed, setAuthed] = React.useState(false);
  const [view, setView] = React.useState('workspace');
  const [toasts, setToasts] = React.useState([]);
  const pushToast = t => {
    const id = Date.now();
    setToasts(ts => [...ts, {
      ...t,
      id
    }]);
    setTimeout(() => setToasts(ts => ts.filter(x => x.id !== id)), 4000);
  };
  if (!authed) return /*#__PURE__*/React.createElement(AuthScreen, {
    onAuth: () => setAuthed(true)
  });
  return /*#__PURE__*/React.createElement("div", {
    className: "app"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement("div", {
    className: "rail"
  }, NAV.map(n => /*#__PURE__*/React.createElement(Tooltip, {
    key: n.id,
    side: "right",
    label: n.label
  }, /*#__PURE__*/React.createElement(IconButton, {
    icon: n.icon,
    label: n.label,
    variant: "ghost",
    active: view === n.id,
    onClick: () => setView(n.id)
  }))), /*#__PURE__*/React.createElement("div", {
    style: {
      flex: 1
    }
  }), /*#__PURE__*/React.createElement(Tooltip, {
    side: "right",
    label: "sign out"
  }, /*#__PURE__*/React.createElement(IconButton, {
    icon: "power",
    label: "sign out",
    variant: "ghost",
    onClick: () => setAuthed(false)
  }))), /*#__PURE__*/React.createElement("div", {
    className: "side"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      height: 'var(--height-bar)',
      borderBottom: 'var(--border-default)',
      display: 'flex',
      alignItems: 'center',
      padding: '0 var(--sp-4)',
      gap: 8
    }
  }, /*#__PURE__*/React.createElement(Icon, {
    name: "terminal",
    size: 14
  }), /*#__PURE__*/React.createElement("span", {
    style: {
      fontFamily: 'var(--font-display)',
      fontSize: 'var(--fs-13)',
      letterSpacing: 'var(--tr-tight)'
    }
  }, "phosphor"), /*#__PURE__*/React.createElement(Badge, {
    tone: "neutral",
    style: {
      marginLeft: 'auto'
    }
  }, "0.7.0")), /*#__PURE__*/React.createElement("div", {
    style: {
      padding: '8px 0',
      borderBottom: 'var(--border-hairline)'
    }
  }, NAV.map(n => /*#__PURE__*/React.createElement("div", {
    key: n.id,
    className: 'navitem' + (view === n.id ? ' navitem--on' : ''),
    onClick: () => setView(n.id)
  }, /*#__PURE__*/React.createElement(Icon, {
    name: n.icon,
    size: 14
  }), n.label))), /*#__PURE__*/React.createElement("div", {
    style: {
      padding: '12px 16px',
      borderBottom: 'var(--border-hairline)'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-label)',
      letterSpacing: 'var(--tr-caps)',
      textTransform: 'uppercase',
      color: 'var(--text-muted)',
      marginBottom: 8
    }
  }, "databases"), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 6,
      font: 'var(--type-body-sm)'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      color: 'var(--accent)'
    }
  }, "\u25B8 acme.db ", /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-disabled)'
    }
  }, "418")), /*#__PURE__*/React.createElement("div", {
    style: {
      color: 'var(--text-secondary)'
    }
  }, "\xA0\xA0widgets.db ", /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-disabled)'
    }
  }, "96")), /*#__PURE__*/React.createElement("div", {
    style: {
      color: 'var(--text-secondary)'
    }
  }, "\xA0\xA0scratch.db ", /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-disabled)'
    }
  }, "3")))), /*#__PURE__*/React.createElement("div", {
    style: {
      padding: '12px 16px',
      borderBottom: 'var(--border-hairline)'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-label)',
      letterSpacing: 'var(--tr-caps)',
      textTransform: 'uppercase',
      color: 'var(--text-muted)',
      marginBottom: 8
    }
  }, "installed"), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      flexWrap: 'wrap',
      gap: 6
    }
  }, /*#__PURE__*/React.createElement(Tag, null, "ctlogs"), /*#__PURE__*/React.createElement(Tag, null, "dns-resolve"), /*#__PURE__*/React.createElement(Tag, null, "url-scan"), /*#__PURE__*/React.createElement(Tag, null, "geoip"), /*#__PURE__*/React.createElement(Tag, null, "hibp"))), /*#__PURE__*/React.createElement("div", {
    style: {
      marginTop: 'auto',
      padding: '12px 16px',
      display: 'grid',
      gap: 6
    }
  }, /*#__PURE__*/React.createElement(KeyHint, {
    keys: ['ctrl', 'k'],
    label: "jump to module"
  }), /*#__PURE__*/React.createElement(KeyHint, {
    keys: ['shift', 'r'],
    label: "rescan"
  }))), view === 'workspace' ? /*#__PURE__*/React.createElement(WorkspaceScreen, {
    onToast: pushToast
  }) : view === 'registry' ? /*#__PURE__*/React.createElement(RegistryScreen, {
    onToast: pushToast
  }) : /*#__PURE__*/React.createElement(SettingsScreen, {
    onToast: pushToast
  })), /*#__PURE__*/React.createElement(StatusBar, {
    items: [{
      label: view === 'workspace' ? 'NORMAL' : view.toUpperCase(),
      accent: true
    }, 'db: acme.db', 'modules: 5', 'spacer', '418 rows', 'registry: sn0int.com', 'ws: connected']
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      position: 'fixed',
      right: 16,
      bottom: 38,
      display: 'grid',
      gap: 8,
      justifyItems: 'end'
    }
  }, toasts.map(t => /*#__PURE__*/React.createElement(Toast, {
    key: t.id,
    tone: t.tone,
    title: t.title,
    onClose: () => setToasts(ts => ts.filter(x => x.id !== t.id))
  }, t.body))));
}
ReactDOM.createRoot(document.getElementById('root')).render(/*#__PURE__*/React.createElement(ConsoleApp, null));
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/console/App.jsx", error: String((e && e.message) || e) }); }

// ui_kits/console/AuthScreen.jsx
try { (() => {
const {
  Panel,
  Button,
  Input,
  Field,
  Checkbox,
  KeyHint,
  StatusDot,
  Terminal
} = window.PhosphorDesignSystem_fb6aa4;
function AuthScreen({
  onAuth
}) {
  const [key, setKey] = React.useState('');
  const [remember, setRemember] = React.useState(true);
  return /*#__PURE__*/React.createElement("div", {
    style: {
      height: '100%',
      display: 'grid',
      gridTemplateColumns: '1fr 1fr',
      background: 'var(--surface-page)'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      padding: '64px 48px',
      display: 'flex',
      flexDirection: 'column',
      justifyContent: 'space-between',
      backgroundImage: 'var(--texture-scanline)'
    }
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-display)',
      letterSpacing: 'var(--tr-tight)'
    }
  }, "phosphor"), /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-body)',
      color: 'var(--text-muted)',
      marginTop: 12
    }
  }, "semi-automatic recon console. enumerate attack surface, keep the output in one format.")), /*#__PURE__*/React.createElement(Terminal, {
    height: 220,
    lines: [{
      tone: 'cmd',
      text: 'phosphor auth --registry sn0int'
    }, {
      tone: 'info',
      text: 'requesting device code'
    }, {
      tone: 'ok',
      text: 'paste the key from the registry to continue'
    }],
    prompt: "auth "
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 24,
      font: 'var(--type-meta)',
      color: 'var(--text-muted)'
    }
  }, /*#__PURE__*/React.createElement(StatusDot, {
    tone: "ok",
    label: "registry reachable"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "idle",
    label: "no active db"
  }))), /*#__PURE__*/React.createElement("div", {
    style: {
      borderLeft: 'var(--border-default)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: 48,
      background: 'var(--surface-inset)'
    }
  }, /*#__PURE__*/React.createElement(Panel, {
    title: "authenticate",
    style: {
      width: 380
    },
    raised: true,
    footer: /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(KeyHint, {
      keys: ['enter'],
      label: "submit"
    }), /*#__PURE__*/React.createElement("span", {
      style: {
        marginLeft: 'auto'
      }
    }, "keys never leave this machine"))
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 16
    }
  }, /*#__PURE__*/React.createElement(Field, {
    label: "registry",
    hint: "self-hosted registries are supported"
  }, /*#__PURE__*/React.createElement(Input, {
    defaultValue: "https://sn0int.com"
  })), /*#__PURE__*/React.createElement(Field, {
    label: "api key",
    hint: "found under account \u2192 keys"
  }, /*#__PURE__*/React.createElement(Input, {
    type: "password",
    placeholder: "sk_live_\u2026",
    value: key,
    onChange: e => setKey(e.target.value)
  })), /*#__PURE__*/React.createElement(Checkbox, {
    checked: remember,
    onChange: e => setRemember(e.target.checked),
    label: "keep me signed in on this host"
  }), /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    block: true,
    icon: "terminal",
    onClick: onAuth
  }, "open console"), /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-meta)',
      color: 'var(--text-muted)',
      textAlign: 'center'
    }
  }, "or ", /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      onAuth();
    }
  }, "continue offline"))))));
}
Object.assign(window, {
  AuthScreen
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/console/AuthScreen.jsx", error: String((e && e.message) || e) }); }

// ui_kits/console/RegistryScreen.jsx
try { (() => {
const {
  Panel,
  Toolbar,
  ToolbarSpacer,
  ToolbarSep,
  Table,
  Button,
  IconButton,
  Input,
  Select,
  Badge,
  Tag,
  Terminal,
  KeyHint,
  Dialog,
  Checkbox
} = window.PhosphorDesignSystem_fb6aa4;
function RegistryScreen({
  onToast
}) {
  const [cat, setCat] = React.useState('all');
  const [q, setQ] = React.useState('');
  const [sel, setSel] = React.useState('kpcyrd/ctlogs');
  const [install, setInstall] = React.useState(null);
  const mods = window.consoleModules.filter(m => (cat === 'all' || m.cat === cat) && (m.id.includes(q) || m.desc.includes(q)));
  const mod = window.consoleModules.find(m => m.id === sel) || mods[0];
  return /*#__PURE__*/React.createElement("div", {
    className: "main"
  }, /*#__PURE__*/React.createElement(Toolbar, null, /*#__PURE__*/React.createElement("span", {
    style: {
      font: 'var(--type-label)',
      letterSpacing: 'var(--tr-caps)',
      textTransform: 'uppercase',
      color: 'var(--text-secondary)'
    }
  }, "registry"), /*#__PURE__*/React.createElement(ToolbarSep, null), /*#__PURE__*/React.createElement(Input, {
    icon: "search",
    placeholder: "search modules",
    value: q,
    onChange: e => setQ(e.target.value),
    style: {
      width: 240
    }
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      width: 160
    }
  }, /*#__PURE__*/React.createElement(Select, {
    options: ['all', 'domains', 'subdomains', 'emails', 'ipaddrs', 'notify'],
    value: cat,
    onChange: e => setCat(e.target.value)
  })), /*#__PURE__*/React.createElement(ToolbarSpacer, null), /*#__PURE__*/React.createElement(KeyHint, {
    keys: ['ctrl', 'k'],
    label: "jump to module"
  }), /*#__PURE__*/React.createElement(ToolbarSep, null), /*#__PURE__*/React.createElement(Button, {
    size: "sm",
    icon: "upload"
  }, "publish")), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gridTemplateColumns: '1fr 340px',
      flex: 1,
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement(Panel, {
    flush: true,
    title: "modules",
    meta: mods.length + ' of ' + window.consoleModules.length,
    style: {
      border: 0,
      borderRight: 'var(--border-default)',
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement("div", {
    className: "scroll",
    style: {
      maxHeight: 660
    }
  }, /*#__PURE__*/React.createElement(Table, {
    rowKey: "id",
    columns: [{
      key: 'id',
      label: 'module'
    }, {
      key: 'ver',
      label: 'version',
      align: 'right'
    }, {
      key: 'cat',
      label: 'category',
      render: m => /*#__PURE__*/React.createElement(Tag, null, m.cat)
    }, {
      key: 'desc',
      label: 'description'
    }, {
      key: 'installs',
      label: 'installs',
      align: 'right'
    }, {
      key: 'act',
      label: '',
      render: m => /*#__PURE__*/React.createElement(Button, {
        size: "sm",
        icon: "download",
        onClick: e => {
          e.stopPropagation();
          setInstall(m);
        }
      }, "install")
    }],
    rows: mods,
    selectedId: sel,
    onSelect: setSel,
    empty: "no module matches that query"
  }))), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gridTemplateRows: 'auto 1fr',
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement(Panel, {
    title: "module",
    actions: /*#__PURE__*/React.createElement(Badge, {
      tone: mod.state
    }, mod.state === 'ok' ? 'verified' : 'unsigned'),
    style: {
      border: 0,
      borderBottom: 'var(--border-default)'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 10
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-heading)'
    }
  }, mod.id), /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-body-sm)',
      color: 'var(--text-secondary)'
    }
  }, mod.desc), /*#__PURE__*/React.createElement("div", {
    className: "kv"
  }, /*#__PURE__*/React.createElement("span", null, "version"), /*#__PURE__*/React.createElement("b", null, mod.ver)), /*#__PURE__*/React.createElement("div", {
    className: "kv"
  }, /*#__PURE__*/React.createElement("span", null, "installs"), /*#__PURE__*/React.createElement("b", null, mod.installs)), /*#__PURE__*/React.createElement("div", {
    className: "kv"
  }, /*#__PURE__*/React.createElement("span", null, "source"), /*#__PURE__*/React.createElement("b", null, mod.cat)), /*#__PURE__*/React.createElement("pre", {
    style: {
      marginTop: 4
    }
  }, '$ phosphor pkg install ' + mod.id), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 8
    }
  }, /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    icon: "download",
    onClick: () => setInstall(mod)
  }, "install"), /*#__PURE__*/React.createElement(IconButton, {
    icon: "external-link",
    label: "open in registry"
  }), /*#__PURE__*/React.createElement(IconButton, {
    icon: "copy",
    label: "copy command",
    onClick: () => onToast({
      tone: 'info',
      title: 'copied',
      body: 'install command on clipboard'
    })
  })))), /*#__PURE__*/React.createElement(Panel, {
    title: "source",
    flush: true,
    style: {
      border: 0,
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement(Terminal, {
    style: {
      border: 0,
      height: 340
    },
    height: 340,
    lines: [{
      text: '-- ' + mod.id + ' ' + mod.ver
    }, {
      text: 'Descr = "' + mod.desc + '"'
    }, {
      text: 'Source = "' + mod.cat + '"'
    }, {
      text: ''
    }, {
      text: 'function run(arg)'
    }, {
      text: '    local r = http_request(session, {})'
    }, {
      text: '    if last_err() then return end'
    }, {
      text: '    for _, name in ipairs(r.names) do'
    }, {
      text: '        db_add("subdomain", { domain_id=arg.id,'
    }, {
      text: '            value=name })'
    }, {
      text: '    end'
    }, {
      text: 'end'
    }]
  })))), /*#__PURE__*/React.createElement(Dialog, {
    open: !!install,
    title: "install module",
    onClose: () => setInstall(null),
    footer: /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(Button, {
      variant: "ghost",
      onClick: () => setInstall(null)
    }, "cancel"), /*#__PURE__*/React.createElement(Button, {
      variant: "primary",
      icon: "download",
      onClick: () => {
        onToast({
          tone: 'ok',
          title: 'module installed',
          body: install.id + ' ' + install.ver
        });
        setInstall(null);
      }
    }, "install"))
  }, install ? /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 12
    }
  }, /*#__PURE__*/React.createElement("div", null, install.id, " ", /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-muted)'
    }
  }, install.ver)), /*#__PURE__*/React.createElement("div", {
    style: {
      color: 'var(--text-muted)'
    }
  }, install.desc), /*#__PURE__*/React.createElement("pre", null, '$ phosphor pkg install ' + install.id), /*#__PURE__*/React.createElement(Checkbox, {
    checked: true,
    onChange: () => {},
    label: "verify signature before running"
  })) : null));
}
Object.assign(window, {
  RegistryScreen
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/console/RegistryScreen.jsx", error: String((e && e.message) || e) }); }

// ui_kits/console/SettingsScreen.jsx
try { (() => {
const {
  Panel,
  Toolbar,
  ToolbarSpacer,
  Tabs,
  Button,
  Input,
  Field,
  Select,
  Checkbox,
  Radio,
  Switch,
  Badge,
  KeyHint,
  Table,
  IconButton
} = window.PhosphorDesignSystem_fb6aa4;
function SettingsScreen({
  onToast
}) {
  const [tab, setTab] = React.useState('runtime');
  const [mode, setMode] = React.useState('passive');
  const [tor, setTor] = React.useState(false);
  const [notify, setNotify] = React.useState(true);
  return /*#__PURE__*/React.createElement("div", {
    className: "main"
  }, /*#__PURE__*/React.createElement(Toolbar, null, /*#__PURE__*/React.createElement("span", {
    style: {
      font: 'var(--type-label)',
      letterSpacing: 'var(--tr-caps)',
      textTransform: 'uppercase',
      color: 'var(--text-secondary)'
    }
  }, "settings"), /*#__PURE__*/React.createElement(Tabs, {
    tabs: ['runtime', 'keys', 'shortcuts'],
    value: tab,
    onChange: setTab,
    style: {
      border: 0,
      marginLeft: 12
    }
  }), /*#__PURE__*/React.createElement(ToolbarSpacer, null), /*#__PURE__*/React.createElement(Button, {
    size: "sm",
    variant: "primary",
    icon: "save",
    onClick: () => onToast({
      tone: 'ok',
      title: 'settings written',
      body: '~/.config/phosphor/config.toml'
    })
  }, "write config")), /*#__PURE__*/React.createElement("div", {
    className: "scroll",
    style: {
      padding: 24,
      display: 'grid',
      gap: 20,
      gridTemplateColumns: '1fr 1fr',
      alignContent: 'start'
    }
  }, tab === 'runtime' ? /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(Panel, {
    title: "scan mode"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 12
    }
  }, [['passive', 'public sources only, no packets to the target'], ['active', 'resolves and connects to discovered hosts']].map(([v, d]) => /*#__PURE__*/React.createElement("div", {
    key: v
  }, /*#__PURE__*/React.createElement(Radio, {
    name: "mode",
    checked: mode === v,
    onChange: () => setMode(v),
    label: v
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-meta)',
      color: 'var(--text-muted)',
      paddingLeft: 28
    }
  }, d))), /*#__PURE__*/React.createElement(Field, {
    label: "concurrency",
    hint: "workers per module"
  }, /*#__PURE__*/React.createElement(Input, {
    type: "number",
    defaultValue: 8
  })), /*#__PURE__*/React.createElement(Field, {
    label: "timeout",
    hint: "seconds before a target is dropped"
  }, /*#__PURE__*/React.createElement(Input, {
    suffix: "s",
    defaultValue: 30
  })))), /*#__PURE__*/React.createElement(Panel, {
    title: "network"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 14
    }
  }, /*#__PURE__*/React.createElement(Switch, {
    checked: tor,
    onChange: e => setTor(e.target.checked),
    label: "route requests through tor"
  }), /*#__PURE__*/React.createElement(Switch, {
    checked: notify,
    onChange: e => setNotify(e.target.checked),
    label: "notify on job completion"
  }), /*#__PURE__*/React.createElement(Field, {
    label: "proxy",
    hint: "socks5 or http"
  }, /*#__PURE__*/React.createElement(Input, {
    prefix: "socks5://",
    placeholder: "127.0.0.1:9050",
    disabled: !tor
  })), /*#__PURE__*/React.createElement(Field, {
    label: "user agent"
  }, /*#__PURE__*/React.createElement(Select, {
    options: ['phosphor/0.7', 'curl/8.6.0', 'chrome/126 (spoofed)']
  })), /*#__PURE__*/React.createElement(Checkbox, {
    checked: true,
    onChange: () => {},
    label: "verify tls certificates"
  }), /*#__PURE__*/React.createElement(Checkbox, {
    checked: false,
    onChange: () => {},
    label: "log request bodies to db"
  })))) : tab === 'keys' ? /*#__PURE__*/React.createElement(Panel, {
    title: "api keys",
    flush: true,
    style: {
      gridColumn: '1 / -1'
    },
    actions: /*#__PURE__*/React.createElement(Button, {
      size: "sm",
      icon: "plus"
    }, "add key")
  }, /*#__PURE__*/React.createElement(Table, {
    columns: [{
      key: 'name',
      label: 'service'
    }, {
      key: 'key',
      label: 'key'
    }, {
      key: 'used',
      label: 'last used',
      align: 'right'
    }, {
      key: 'state',
      label: 'state',
      render: r => /*#__PURE__*/React.createElement(Badge, {
        tone: r.state
      }, r.state === 'ok' ? 'valid' : 'rejected')
    }, {
      key: 'act',
      label: '',
      render: () => /*#__PURE__*/React.createElement(IconButton, {
        icon: "trash-2",
        label: "revoke",
        variant: "ghost",
        size: "sm"
      })
    }],
    rows: [{
      id: 1,
      name: 'hibp',
      key: 'sk_live_9f2b…c41d',
      used: '4m ago',
      state: 'ok'
    }, {
      id: 2,
      name: 'shodan',
      key: 'sk_live_7ac1…9b30',
      used: '2h ago',
      state: 'ok'
    }, {
      id: 3,
      name: 'virustotal',
      key: 'sk_live_1e08…44fa',
      used: '3d ago',
      state: 'err'
    }]
  })) : /*#__PURE__*/React.createElement(Panel, {
    title: "shortcuts",
    style: {
      gridColumn: '1 / -1'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gridTemplateColumns: 'repeat(2, 1fr)',
      gap: '10px 32px'
    }
  }, [[['ctrl', 'k'], 'jump to module'], [['shift', 'r'], 'rescan current scope'], [['g', 'w'], 'go to workspace'], [['g', 'r'], 'go to registry'], [['/'], 'focus filter'], [['ctrl', 'c'], 'abort running job'], [['j'], 'next row'], [['k'], 'previous row']].map(([k, l], i) => /*#__PURE__*/React.createElement("div", {
    key: i,
    style: {
      display: 'flex',
      justifyContent: 'space-between',
      borderBottom: 'var(--border-hairline)',
      padding: '6px 0'
    }
  }, /*#__PURE__*/React.createElement("span", {
    style: {
      font: 'var(--type-body-sm)',
      color: 'var(--text-secondary)'
    }
  }, l), /*#__PURE__*/React.createElement(KeyHint, {
    keys: k
  })))))));
}
Object.assign(window, {
  SettingsScreen
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/console/SettingsScreen.jsx", error: String((e && e.message) || e) }); }

// ui_kits/console/WorkspaceScreen.jsx
try { (() => {
const {
  Panel,
  Toolbar,
  ToolbarSpacer,
  ToolbarSep,
  Table,
  Tabs,
  Button,
  IconButton,
  Input,
  Badge,
  Tag,
  Terminal,
  Meter,
  StatusDot,
  Switch,
  Tooltip,
  Dialog
} = window.PhosphorDesignSystem_fb6aa4;
function WorkspaceScreen({
  onToast
}) {
  const [tab, setTab] = React.useState('hosts');
  const [sel, setSel] = React.useState(2);
  const [live, setLive] = React.useState(true);
  const [confirm, setConfirm] = React.useState(false);
  const [q, setQ] = React.useState('');
  const rows = window.consoleHosts.filter(h => h.host.includes(q));
  const row = window.consoleHosts.find(h => h.id === sel);
  return /*#__PURE__*/React.createElement("div", {
    className: "main"
  }, /*#__PURE__*/React.createElement(Toolbar, null, /*#__PURE__*/React.createElement("span", {
    style: {
      font: 'var(--type-label)',
      letterSpacing: 'var(--tr-caps)',
      textTransform: 'uppercase',
      color: 'var(--text-secondary)'
    }
  }, "acme.tld"), /*#__PURE__*/React.createElement(Badge, {
    tone: "accent"
  }, "scope 418"), /*#__PURE__*/React.createElement(ToolbarSep, null), /*#__PURE__*/React.createElement(Input, {
    icon: "search",
    placeholder: "filter hosts",
    value: q,
    onChange: e => setQ(e.target.value),
    style: {
      width: 200
    }
  }), /*#__PURE__*/React.createElement(ToolbarSpacer, null), /*#__PURE__*/React.createElement(Switch, {
    checked: live,
    onChange: e => setLive(e.target.checked),
    label: "live tail",
    style: {
      whiteSpace: 'nowrap',
      marginRight: 'var(--sp-2)'
    }
  }), /*#__PURE__*/React.createElement(ToolbarSep, null), /*#__PURE__*/React.createElement(Tooltip, {
    label: "rescan (shift+r)"
  }, /*#__PURE__*/React.createElement(IconButton, {
    icon: "refresh-cw",
    label: "rescan",
    variant: "ghost",
    onClick: () => onToast({
      tone: 'ok',
      title: 'rescan queued',
      body: '4 modules · 418 targets'
    })
  })), /*#__PURE__*/React.createElement(Tooltip, {
    label: "drop scope"
  }, /*#__PURE__*/React.createElement(IconButton, {
    icon: "trash-2",
    label: "drop scope",
    variant: "ghost",
    onClick: () => setConfirm(true)
  })), /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    size: "sm",
    icon: "play",
    onClick: () => onToast({
      tone: 'ok',
      title: 'run started',
      body: 'ctlogs → dns-resolve → url-scan'
    })
  }, "run")), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gridTemplateColumns: '1fr 300px',
      flex: 1,
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gridTemplateRows: '1fr 260px',
      minWidth: 0,
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement(Panel, {
    flush: true,
    style: {
      border: 0,
      borderBottom: 'var(--border-default)',
      minHeight: 0
    },
    title: /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("span", null, "results"), /*#__PURE__*/React.createElement(Tabs, {
      tabs: [{
        id: 'hosts',
        label: 'hosts',
        count: 418
      }, {
        id: 'certs',
        label: 'certs',
        count: 26
      }, {
        id: 'emails',
        label: 'emails',
        count: 37
      }],
      value: tab,
      onChange: setTab,
      style: {
        border: 0,
        marginLeft: 12
      }
    })),
    actions: /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("span", {
      style: {
        font: 'var(--type-meta)',
        color: 'var(--text-muted)',
        whiteSpace: 'nowrap'
      }
    }, rows.length, " shown"), /*#__PURE__*/React.createElement(IconButton, {
      icon: "download",
      label: "export",
      variant: "ghost",
      size: "sm"
    }))
  }, /*#__PURE__*/React.createElement("div", {
    className: "scroll",
    style: {
      maxHeight: 380
    }
  }, /*#__PURE__*/React.createElement(Table, {
    columns: [{
      key: 'host',
      label: 'host'
    }, {
      key: 'ip',
      label: 'address'
    }, {
      key: 'ports',
      label: 'ports',
      align: 'right'
    }, {
      key: 'seen',
      label: 'last seen',
      align: 'right'
    }, {
      key: 'state',
      label: 'state',
      render: r => /*#__PURE__*/React.createElement(Badge, {
        tone: r.state
      }, r.state)
    }],
    rows: rows,
    selectedId: sel,
    onSelect: setSel,
    empty: "no host matches that filter"
  }))), /*#__PURE__*/React.createElement(Panel, {
    title: "output",
    meta: live ? '· tailing' : '',
    flush: true,
    style: {
      border: 0,
      minHeight: 0
    },
    actions: /*#__PURE__*/React.createElement(StatusDot, {
      tone: "info",
      live: live,
      label: live ? 'tailing' : 'paused'
    })
  }, /*#__PURE__*/React.createElement(Terminal, {
    height: 218,
    lines: window.consoleLog,
    prompt: "",
    style: {
      border: 0,
      height: 218
    }
  }))), /*#__PURE__*/React.createElement("div", {
    style: {
      borderLeft: 'var(--border-default)',
      display: 'grid',
      gridTemplateRows: 'auto auto 1fr',
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement(Panel, {
    title: "host",
    style: {
      border: 0,
      borderBottom: 'var(--border-default)'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 6
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-heading)',
      color: 'var(--text-primary)'
    }
  }, row.host), /*#__PURE__*/React.createElement("div", {
    className: "kv"
  }, /*#__PURE__*/React.createElement("span", null, "address"), /*#__PURE__*/React.createElement("b", null, row.ip)), /*#__PURE__*/React.createElement("div", {
    className: "kv"
  }, /*#__PURE__*/React.createElement("span", null, "open ports"), /*#__PURE__*/React.createElement("b", null, row.ports)), /*#__PURE__*/React.createElement("div", {
    className: "kv"
  }, /*#__PURE__*/React.createElement("span", null, "last seen"), /*#__PURE__*/React.createElement("b", null, row.seen)), /*#__PURE__*/React.createElement("div", {
    className: "kv"
  }, /*#__PURE__*/React.createElement("span", null, "tls"), /*#__PURE__*/React.createElement("b", null, row.state === 'warn' ? 'expired' : 'valid')), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 6,
      marginTop: 8,
      flexWrap: 'wrap'
    }
  }, /*#__PURE__*/React.createElement(Tag, {
    icon: "globe"
  }, "subdomain"), /*#__PURE__*/React.createElement(Tag, {
    icon: "lock"
  }, "tls"), /*#__PURE__*/React.createElement(Tag, {
    icon: "server"
  }, "http")))), /*#__PURE__*/React.createElement(Panel, {
    title: "job",
    style: {
      border: 0,
      borderBottom: 'var(--border-default)'
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 12
    }
  }, /*#__PURE__*/React.createElement(Meter, {
    label: "dns-resolve",
    value: 74
  }), /*#__PURE__*/React.createElement(Meter, {
    label: "url-scan",
    value: 31
  }), /*#__PURE__*/React.createElement(Meter, {
    ascii: true,
    value: 74,
    showValue: false
  }))), /*#__PURE__*/React.createElement(Panel, {
    title: "workers",
    flush: true,
    style: {
      border: 0,
      minHeight: 0
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      padding: '12px 16px',
      display: 'grid',
      gap: 10
    }
  }, /*#__PURE__*/React.createElement(StatusDot, {
    tone: "ok",
    label: "worker-01  ctlogs"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "ok",
    label: "worker-02  dns-resolve"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "info",
    live: true,
    label: "worker-03  url-scan"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "idle",
    label: "worker-04  idle"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "err",
    label: "worker-05  crashed 12:04"
  }))))), /*#__PURE__*/React.createElement(Dialog, {
    open: confirm,
    title: "drop scope",
    onClose: () => setConfirm(false),
    footer: /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(Button, {
      variant: "ghost",
      onClick: () => setConfirm(false)
    }, "cancel"), /*#__PURE__*/React.createElement(Button, {
      variant: "danger",
      icon: "trash-2",
      onClick: () => {
        setConfirm(false);
        onToast({
          tone: 'err',
          title: 'scope dropped',
          body: '418 rows deleted from acme.db'
        });
      }
    }, "drop 418 rows"))
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 12
    }
  }, /*#__PURE__*/React.createElement("div", null, "this deletes every host, cert and email collected for acme.tld. the db file stays on disk."), /*#__PURE__*/React.createElement(Input, {
    placeholder: "type acme.tld to confirm"
  }))));
}
Object.assign(window, {
  WorkspaceScreen
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/console/WorkspaceScreen.jsx", error: String((e && e.message) || e) }); }

// ui_kits/console/data.jsx
try { (() => {
const consoleHosts = [{
  id: 1,
  host: 'api.acme.tld',
  ip: '198.51.100.24',
  ports: 3,
  seen: '2m ago',
  state: 'ok'
}, {
  id: 2,
  host: 'mail.acme.tld',
  ip: '198.51.100.9',
  ports: 5,
  seen: '2m ago',
  state: 'warn'
}, {
  id: 3,
  host: 'vpn.acme.tld',
  ip: '203.0.113.77',
  ports: 1,
  seen: '11m ago',
  state: 'err'
}, {
  id: 4,
  host: 'staging.acme.tld',
  ip: '198.51.100.51',
  ports: 2,
  seen: '14m ago',
  state: 'ok'
}, {
  id: 5,
  host: 'git.acme.tld',
  ip: '198.51.100.12',
  ports: 2,
  seen: '18m ago',
  state: 'ok'
}, {
  id: 6,
  host: 'legacy.acme.tld',
  ip: '192.0.2.8',
  ports: 7,
  seen: '1h ago',
  state: 'warn'
}, {
  id: 7,
  host: 'cdn.acme.tld',
  ip: '203.0.113.4',
  ports: 2,
  seen: '1h ago',
  state: 'ok'
}];
const consoleLog = [{
  tone: 'cmd',
  text: 'sn0int run ctlogs --target acme.tld'
}, {
  tone: 'info',
  text: '12:04:11  querying certificate transparency logs'
}, {
  tone: 'ok',
  text: '12:04:19  418 subdomains added to scope'
}, {
  tone: 'info',
  text: '12:04:19  running dns-resolve on 418 subdomains'
}, {
  tone: 'ok',
  text: '12:04:44  312 records resolved'
}, {
  tone: 'warn',
  text: '12:04:44  3 certificates expired (mail, legacy, vpn)'
}, {
  tone: 'err',
  text: '12:04:51  vpn.acme.tld: connection timed out after 30s'
}, {
  tone: 'info',
  text: '12:04:52  db written to ~/.local/share/sn0int/acme.db'
}];
const consoleModules = [{
  id: 'kpcyrd/ctlogs',
  ver: '0.7.0',
  cat: 'domains',
  desc: 'query certificate transparency logs to discover subdomains',
  installs: '18.2k',
  state: 'ok'
}, {
  id: 'kpcyrd/dns-resolve',
  ver: '0.3.1',
  cat: 'subdomains',
  desc: 'resolve subdomains and verify the record is visible',
  installs: '15.9k',
  state: 'ok'
}, {
  id: 'kpcyrd/url-scan',
  ver: '0.5.3',
  cat: 'subdomains',
  desc: 'scan subdomains for websites',
  installs: '12.1k',
  state: 'ok'
}, {
  id: 'ysf/hibp',
  ver: '0.2.1',
  cat: 'emails',
  desc: 'check email addresses for password leaks',
  installs: '9.8k',
  state: 'warn'
}, {
  id: 'kpcyrd/geoip',
  ver: '0.1.0',
  cat: 'ipaddrs',
  desc: 'run a geoip lookup for an ip address',
  installs: '8.4k',
  state: 'ok'
}, {
  id: 'kpcyrd/pgp-keyserver',
  ver: '0.3.2',
  cat: 'domains',
  desc: 'query pgp keyserver for email addresses',
  installs: '6.2k',
  state: 'ok'
}, {
  id: 'kpcyrd/axfr',
  ver: '0.3.0',
  cat: 'domains',
  desc: 'try a zone transfer for subdomains',
  installs: '5.1k',
  state: 'ok'
}, {
  id: 'kpcyrd/notify-signal',
  ver: '0.1.0',
  cat: 'notify',
  desc: 'send a notification with signal',
  installs: '2.7k',
  state: 'ok'
}];
Object.assign(window, {
  consoleHosts,
  consoleLog,
  consoleModules
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/console/data.jsx", error: String((e && e.message) || e) }); }

// ui_kits/registry_site/DocsPage.jsx
try { (() => {
const {
  Panel,
  Toast,
  KeyHint,
  Badge,
  Input,
  Icon
} = window.PhosphorDesignSystem_fb6aa4;
const DOC_NAV = [['getting started', ['install', 'first scan', 'databases']], ['modules', ['writing a module', 'lua api', 'publishing']], ['reference', ['cli', 'config.toml', 'entity types']]];
function DocsPage() {
  const [active, setActive] = React.useState('first scan');
  return /*#__PURE__*/React.createElement("div", {
    className: "wrap",
    style: {
      display: 'grid',
      gridTemplateColumns: '220px 1fr 200px',
      gap: 40,
      padding: '32px 24px 0',
      alignItems: 'start'
    }
  }, /*#__PURE__*/React.createElement("aside", {
    className: "docnav",
    style: {
      position: 'sticky',
      top: 24
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      marginBottom: 16
    }
  }, /*#__PURE__*/React.createElement(Input, {
    icon: "search",
    placeholder: "search docs"
  })), DOC_NAV.map(([group, items]) => /*#__PURE__*/React.createElement("div", {
    key: group,
    style: {
      marginBottom: 20
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-label)',
      letterSpacing: 'var(--tr-caps)',
      textTransform: 'uppercase',
      color: 'var(--text-muted)',
      marginBottom: 6
    }
  }, group), items.map(i => /*#__PURE__*/React.createElement("a", {
    key: i,
    href: "#",
    onClick: e => {
      e.preventDefault();
      setActive(i);
    },
    style: active === i ? {
      color: 'var(--accent)'
    } : undefined
  }, active === i ? '▸ ' : '\u00a0\u00a0', i))))), /*#__PURE__*/React.createElement("article", {
    className: "prose"
  }, /*#__PURE__*/React.createElement("div", {
    className: "brackets",
    style: {
      marginBottom: 8
    }
  }, /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-disabled)'
    }
  }, "docs / getting started / ", active)), /*#__PURE__*/React.createElement("h2", null, active), /*#__PURE__*/React.createElement("p", {
    style: {
      marginTop: 16
    }
  }, "a scan starts from a single entity \u2014 usually a domain. phosphor adds it to the scope, then runs installed modules against everything in scope until nothing new appears."), /*#__PURE__*/React.createElement("h3", null, "add a target"), /*#__PURE__*/React.createElement("pre", null, '$ phosphor add domain acme.tld\n[+] domain acme.tld added'), /*#__PURE__*/React.createElement("h3", null, "run a module"), /*#__PURE__*/React.createElement("p", {
    style: {
      marginTop: 12
    }
  }, "modules read from the db and write back into it. nothing leaves your machine except the requests the module makes."), /*#__PURE__*/React.createElement("pre", null, '$ phosphor run kpcyrd/ctlogs\n[*] querying certificate transparency logs\n[+] 418 subdomains added to scope\n[!] 3 certificates expired'), /*#__PURE__*/React.createElement("div", {
    style: {
      margin: '24px 0'
    }
  }, /*#__PURE__*/React.createElement(Toast, {
    tone: "warn",
    title: "active modules send packets to the target"
  }, "passive modules only read public sources. check the module source before running it.")), /*#__PURE__*/React.createElement("h3", null, "inspect the scope"), /*#__PURE__*/React.createElement("p", {
    style: {
      marginTop: 12
    }
  }, "every entity type has its own table. filters use the same expression syntax everywhere:"), /*#__PURE__*/React.createElement("pre", null, '$ phosphor select subdomains where "value like %.acme.tld"'), /*#__PURE__*/React.createElement("ul", {
    style: {
      marginTop: 16
    }
  }, /*#__PURE__*/React.createElement("li", null, /*#__PURE__*/React.createElement("code", null, "add"), " \u2014 insert an entity into the scope"), /*#__PURE__*/React.createElement("li", null, /*#__PURE__*/React.createElement("code", null, "run"), " \u2014 execute a module against the scope"), /*#__PURE__*/React.createElement("li", null, /*#__PURE__*/React.createElement("code", null, "select"), " \u2014 query what has been collected"), /*#__PURE__*/React.createElement("li", null, /*#__PURE__*/React.createElement("code", null, "export"), " \u2014 write json or csv to stdout")), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 16,
      margin: '32px 0 48px'
    }
  }, /*#__PURE__*/React.createElement(Panel, {
    title: "next",
    style: {
      flex: 1
    }
  }, /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      setActive('databases');
    }
  }, "databases \u2192")), /*#__PURE__*/React.createElement(Panel, {
    title: "previous",
    style: {
      flex: 1
    }
  }, /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      setActive('install');
    }
  }, "\u2190 install")))), /*#__PURE__*/React.createElement("aside", {
    style: {
      position: 'sticky',
      top: 24,
      font: 'var(--type-meta)',
      color: 'var(--text-muted)',
      display: 'grid',
      gap: 10
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      font: 'var(--type-label)',
      letterSpacing: 'var(--tr-caps)',
      textTransform: 'uppercase'
    }
  }, "on this page"), ['add a target', 'run a module', 'inspect the scope'].map(h => /*#__PURE__*/React.createElement("a", {
    key: h,
    href: "#",
    onClick: e => e.preventDefault(),
    style: {
      border: 0,
      color: 'var(--text-secondary)'
    }
  }, h)), /*#__PURE__*/React.createElement("div", {
    style: {
      marginTop: 12,
      display: 'grid',
      gap: 6
    }
  }, /*#__PURE__*/React.createElement(Badge, {
    tone: "neutral"
  }, "v0.7.0"), /*#__PURE__*/React.createElement(KeyHint, {
    keys: ['/'],
    label: "search docs"
  }), /*#__PURE__*/React.createElement("span", null, "edited 4 days ago"))));
}
Object.assign(window, {
  DocsPage
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/registry_site/DocsPage.jsx", error: String((e && e.message) || e) }); }

// ui_kits/registry_site/ModulePage.jsx
try { (() => {
const {
  Panel,
  Button,
  IconButton,
  Badge,
  Tag,
  Tabs,
  Table,
  Terminal,
  StatusDot
} = window.PhosphorDesignSystem_fb6aa4;
function ModulePage({
  go
}) {
  const [tab, setTab] = React.useState('source');
  return /*#__PURE__*/React.createElement("div", {
    className: "wrap",
    style: {
      padding: '32px 24px 0'
    }
  }, /*#__PURE__*/React.createElement("div", {
    className: "brackets",
    style: {
      marginBottom: 24
    }
  }, /*#__PURE__*/React.createElement("a", {
    href: "#",
    onClick: e => {
      e.preventDefault();
      go('index');
    }
  }, "[ \u2190 modules ]"), /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-disabled)'
    }
  }, "/ domains / ctlogs")), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gridTemplateColumns: '1fr 320px',
      gap: 32,
      alignItems: 'start'
    }
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      alignItems: 'baseline',
      gap: 12,
      flexWrap: 'wrap'
    }
  }, /*#__PURE__*/React.createElement("h2", null, "kpcyrd/ctlogs"), /*#__PURE__*/React.createElement(Badge, {
    tone: "neutral"
  }, "0.7.0"), /*#__PURE__*/React.createElement(Badge, {
    tone: "ok"
  }, "verified")), /*#__PURE__*/React.createElement("p", {
    style: {
      marginTop: 12
    }
  }, "query certificate transparency logs to discover subdomains of a domain."), /*#__PURE__*/React.createElement("pre", {
    style: {
      marginTop: 8
    }
  }, "$ phosphor pkg install kpcyrd/ctlogs"), /*#__PURE__*/React.createElement(Tabs, {
    tabs: [{
      id: 'source',
      label: 'source'
    }, {
      id: 'versions',
      label: 'versions',
      count: 7
    }, {
      id: 'output',
      label: 'sample output'
    }],
    value: tab,
    onChange: setTab,
    style: {
      marginTop: 28
    }
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      marginTop: 16
    }
  }, tab === 'source' ? /*#__PURE__*/React.createElement(Terminal, {
    height: 340,
    lines: [{
      text: '-- Description: query certificate transparency logs'
    }, {
      text: '-- Version: 0.7.0'
    }, {
      text: '-- Source: domains'
    }, {
      text: '-- License: GPL-3.0'
    }, {
      text: ''
    }, {
      text: 'function run(arg)'
    }, {
      text: '    local url = "https://crt.sh/?q=%25." .. arg.value'
    }, {
      text: '    local r = http_request(session, "GET", url, {})'
    }, {
      text: '    if last_err() then return end'
    }, {
      text: ''
    }, {
      text: '    for _, name in ipairs(html_select_list(r.text, "td.cn")) do'
    }, {
      text: '        db_add("subdomain", {'
    }, {
      text: '            domain_id = arg.id,'
    }, {
      text: '            value = name.text,'
    }, {
      text: '        })'
    }, {
      text: '    end'
    }, {
      text: 'end'
    }]
  }) : tab === 'versions' ? /*#__PURE__*/React.createElement(Panel, {
    flush: true
  }, /*#__PURE__*/React.createElement(Table, {
    columns: [{
      key: 'v',
      label: 'version'
    }, {
      key: 'date',
      label: 'published',
      align: 'right'
    }, {
      key: 'sha',
      label: 'sha256'
    }, {
      key: 'state',
      label: '',
      render: r => /*#__PURE__*/React.createElement(Badge, {
        tone: r.state
      }, r.state === 'ok' ? 'signed' : 'yanked')
    }],
    rows: [{
      id: 1,
      v: '0.7.0',
      date: '14m ago',
      sha: 'e3b0c442…1b7852b8',
      state: 'ok'
    }, {
      id: 2,
      v: '0.6.2',
      date: '3 months ago',
      sha: '9f86d081…0e5a0b7f',
      state: 'ok'
    }, {
      id: 3,
      v: '0.6.1',
      date: '5 months ago',
      sha: '2c26b46b…6d97549f',
      state: 'err'
    }, {
      id: 4,
      v: '0.6.0',
      date: '7 months ago',
      sha: 'fcde2b2e…83d0b7b8',
      state: 'ok'
    }]
  })) : /*#__PURE__*/React.createElement(Terminal, {
    height: 340,
    lines: [{
      tone: 'cmd',
      text: 'phosphor run kpcyrd/ctlogs -t acme.tld'
    }, {
      tone: 'info',
      text: 'GET https://crt.sh/?q=%25.acme.tld'
    }, {
      tone: 'ok',
      text: 'subdomain: api.acme.tld'
    }, {
      tone: 'ok',
      text: 'subdomain: mail.acme.tld'
    }, {
      tone: 'ok',
      text: 'subdomain: staging.acme.tld'
    }, {
      tone: 'warn',
      text: 'duplicate: www.acme.tld (already in scope)'
    }, {
      tone: 'info',
      text: '418 rows written in 8.2s'
    }]
  }))), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 16
    }
  }, /*#__PURE__*/React.createElement(Panel, {
    title: "install"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 10
    }
  }, /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    block: true,
    icon: "download"
  }, "copy install command"), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 8
    }
  }, /*#__PURE__*/React.createElement(IconButton, {
    icon: "github",
    label: "source repo"
  }), /*#__PURE__*/React.createElement(IconButton, {
    icon: "flag",
    label: "report module"
  }), /*#__PURE__*/React.createElement(IconButton, {
    icon: "share-2",
    label: "share"
  })))), /*#__PURE__*/React.createElement(Panel, {
    title: "metadata"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 6,
      font: 'var(--type-body-sm)',
      color: 'var(--text-secondary)'
    }
  }, [['author', 'kpcyrd'], ['license', 'GPL-3.0'], ['installs', '18.2k'], ['keyring', 'not required'], ['published', '14m ago'], ['size', '4.1 kB']].map(([k, v]) => /*#__PURE__*/React.createElement("div", {
    key: k,
    style: {
      display: 'flex',
      justifyContent: 'space-between'
    }
  }, /*#__PURE__*/React.createElement("span", null, k), /*#__PURE__*/React.createElement("span", {
    style: {
      color: 'var(--text-primary)'
    }
  }, v))))), /*#__PURE__*/React.createElement(Panel, {
    title: "accepts"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 6,
      flexWrap: 'wrap'
    }
  }, /*#__PURE__*/React.createElement(Tag, {
    icon: "globe"
  }, "domain"), /*#__PURE__*/React.createElement(Tag, {
    icon: "hash"
  }, "subdomain"))), /*#__PURE__*/React.createElement(Panel, {
    title: "status"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'grid',
      gap: 8
    }
  }, /*#__PURE__*/React.createElement(StatusDot, {
    tone: "ok",
    label: "last run succeeded"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "info",
    label: "upstream reachable"
  }))))));
}
Object.assign(window, {
  ModulePage
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/registry_site/ModulePage.jsx", error: String((e && e.message) || e) }); }

// ui_kits/registry_site/RegistryIndex.jsx
try { (() => {
const {
  Input,
  Button,
  Badge,
  Tag,
  Terminal,
  StatusDot,
  Panel
} = window.PhosphorDesignSystem_fb6aa4;
const CATEGORIES = {
  domains: [['kpcyrd/ctlogs', '0.7.0', 'query certificate transparency logs to discover subdomains'], ['kpcyrd/axfr', '0.3.0', 'try a zone transfer for subdomains'], ['kpcyrd/pgp-keyserver', '0.3.2', 'query pgp keyserver for email addresses'], ['ysf/github-subdomains', '0.2.0', 'gathers subdomains via github']],
  subdomains: [['kpcyrd/dns-resolve', '0.3.1', 'resolve subdomains and verify the record is visible'], ['kpcyrd/url-scan', '0.5.3', 'scan subdomains for websites'], ['kpcyrd/cname-harvest', '0.3.0', 'query for cnames to find subdomains']],
  emails: [['ysf/hibp', '0.2.1', 'check email addresses for password leaks'], ['kpcyrd/smtp-check', '0.3.0', 'verify email address by asking the smtp server']],
  ipaddrs: [['kpcyrd/geoip', '0.1.0', 'run a geoip lookup for an ip address'], ['kpcyrd/asn', '0.1.0', 'run an asn lookup for an ip address'], ['kpcyrd/dns-ptr', '0.2.0', 'run reverse dns lookups']],
  notifications: [['kpcyrd/notify-signal', '0.1.0', 'send a notification with signal'], ['kpcyrd/notify-slack', '0.1.1', 'send a notification with slack']]
};
function RegistryIndex({
  go
}) {
  const [q, setQ] = React.useState('');
  const match = m => (m[0] + m[2]).includes(q);
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement("section", {
    className: "hero"
  }, /*#__PURE__*/React.createElement("div", {
    className: "wrap",
    style: {
      padding: '56px 24px 48px',
      display: 'grid',
      gridTemplateColumns: '1fr 420px',
      gap: 48,
      alignItems: 'start'
    }
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("h1", {
    style: {
      maxWidth: '18ch'
    }
  }, "the hottest recon modules on the netblock"), /*#__PURE__*/React.createElement("p", {
    style: {
      marginTop: 20,
      color: 'var(--text-secondary)'
    }
  }, "phosphor is a semi-automatic osint framework and package manager. it enumerates attack surface from public sources and maps everything into one format for followup."), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 12,
      marginTop: 24,
      alignItems: 'center'
    }
  }, /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    icon: "download"
  }, "install phosphor"), /*#__PURE__*/React.createElement(Button, {
    variant: "ghost",
    iconRight: "chevron-right",
    onClick: () => go('docs')
  }, "read the docs")), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 24,
      marginTop: 28
    }
  }, /*#__PURE__*/React.createElement(StatusDot, {
    tone: "ok",
    label: "registry online"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "info",
    label: "132 modules"
  }), /*#__PURE__*/React.createElement(StatusDot, {
    tone: "idle",
    label: "last upload 14m ago"
  }))), /*#__PURE__*/React.createElement(Terminal, {
    height: 200,
    lines: [{
      tone: 'cmd',
      text: 'phosphor pkg install kpcyrd/ctlogs'
    }, {
      tone: 'ok',
      text: 'installed ctlogs 0.7.0'
    }, {
      tone: 'cmd',
      text: 'phosphor run ctlogs -t acme.tld'
    }, {
      tone: 'ok',
      text: '418 subdomains added to scope'
    }, {
      tone: 'warn',
      text: '3 certificates expired'
    }],
    prompt: ""
  }))), /*#__PURE__*/React.createElement("div", {
    className: "wrap",
    style: {
      paddingBottom: 24
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      alignItems: 'center',
      gap: 16,
      marginTop: 32
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      width: 320
    }
  }, /*#__PURE__*/React.createElement(Input, {
    icon: "search",
    placeholder: "filter modules",
    value: q,
    onChange: e => setQ(e.target.value)
  })), /*#__PURE__*/React.createElement("div", {
    style: {
      display: 'flex',
      gap: 8,
      flexWrap: 'wrap'
    }
  }, Object.keys(CATEGORIES).map(c => /*#__PURE__*/React.createElement(Tag, {
    key: c,
    icon: "hash"
  }, c))), /*#__PURE__*/React.createElement("span", {
    style: {
      marginLeft: 'auto',
      font: 'var(--type-meta)',
      color: 'var(--text-muted)'
    }
  }, "sorted by installs")), Object.entries(CATEGORIES).map(([cat, mods]) => {
    const shown = mods.filter(match);
    if (!shown.length) return null;
    return /*#__PURE__*/React.createElement("section", {
      key: cat
    }, /*#__PURE__*/React.createElement("div", {
      className: "seclabel"
    }, "[ ", cat, " ]"), shown.map(m => /*#__PURE__*/React.createElement("div", {
      className: "modrow",
      key: m[0],
      onClick: () => go('module'),
      style: {
        cursor: 'pointer'
      }
    }, /*#__PURE__*/React.createElement("a", {
      href: "#",
      onClick: e => {
        e.preventDefault();
        go('module');
      }
    }, m[0]), /*#__PURE__*/React.createElement("span", {
      className: "v"
    }, m[1]), /*#__PURE__*/React.createElement("span", {
      className: "d"
    }, m[2]))));
  })));
}
Object.assign(window, {
  RegistryIndex,
  CATEGORIES
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/registry_site/RegistryIndex.jsx", error: String((e && e.message) || e) }); }

// ui_kits/registry_site/Site.jsx
try { (() => {
function Site() {
  const [view, setView] = React.useState('index');
  React.useEffect(() => {
    window.scrollTo(0, 0);
  }, [view]);
  return /*#__PURE__*/React.createElement(React.Fragment, null, /*#__PURE__*/React.createElement(SiteHeader, {
    view: view,
    go: setView
  }), view === 'index' ? /*#__PURE__*/React.createElement(RegistryIndex, {
    go: setView
  }) : view === 'module' ? /*#__PURE__*/React.createElement(ModulePage, {
    go: setView
  }) : /*#__PURE__*/React.createElement(DocsPage, null), /*#__PURE__*/React.createElement(SiteFooter, null));
}
ReactDOM.createRoot(document.getElementById('root')).render(/*#__PURE__*/React.createElement(Site, null));
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/registry_site/Site.jsx", error: String((e && e.message) || e) }); }

// ui_kits/registry_site/SiteChrome.jsx
try { (() => {
const {
  Icon,
  Badge,
  KeyHint
} = window.PhosphorDesignSystem_fb6aa4;
const SITE_LINKS = ['github', 'docs', 'irc', 'mastodon', 'rss'];
function SiteHeader({
  view,
  go
}) {
  return /*#__PURE__*/React.createElement("header", {
    className: "sitehead"
  }, /*#__PURE__*/React.createElement("div", {
    className: "wrap",
    style: {
      display: 'flex',
      alignItems: 'center',
      gap: 24,
      height: 56
    }
  }, /*#__PURE__*/React.createElement("a", {
    href: "#",
    className: "brand",
    style: {
      border: 0,
      color: 'var(--text-primary)'
    },
    onClick: e => {
      e.preventDefault();
      go('index');
    }
  }, "phosphor"), /*#__PURE__*/React.createElement("span", {
    style: {
      font: 'var(--type-meta)',
      color: 'var(--text-muted)'
    }
  }, "registry"), /*#__PURE__*/React.createElement("nav", {
    className: "brackets",
    style: {
      marginLeft: 24
    }
  }, [['index', 'modules'], ['docs', 'docs']].map(([id, label]) => /*#__PURE__*/React.createElement("a", {
    key: id,
    href: "#",
    onClick: e => {
      e.preventDefault();
      go(id);
    },
    style: {
      color: view === id ? 'var(--accent)' : undefined
    }
  }, "[ ", label, " ]")), SITE_LINKS.map(l => /*#__PURE__*/React.createElement("a", {
    key: l,
    href: "#",
    onClick: e => e.preventDefault()
  }, "[ ", l, " ]"))), /*#__PURE__*/React.createElement("span", {
    style: {
      marginLeft: 'auto',
      display: 'flex',
      alignItems: 'center',
      gap: 12
    }
  }, /*#__PURE__*/React.createElement(KeyHint, {
    keys: ['/'],
    label: "search"
  }), /*#__PURE__*/React.createElement(Badge, {
    tone: "neutral"
  }, "0.7.0"))));
}
function SiteFooter() {
  return /*#__PURE__*/React.createElement("footer", {
    className: "foot"
  }, /*#__PURE__*/React.createElement("div", {
    className: "wrap",
    style: {
      display: 'flex',
      gap: 24,
      flexWrap: 'wrap'
    }
  }, /*#__PURE__*/React.createElement("span", null, "phosphor registry \u2014 modules are user-submitted and run on your machine"), /*#__PURE__*/React.createElement("span", {
    style: {
      marginLeft: 'auto',
      display: 'flex',
      gap: 16
    }
  }, SITE_LINKS.map(l => /*#__PURE__*/React.createElement("a", {
    key: l,
    href: "#",
    onClick: e => e.preventDefault()
  }, "[ ", l, " ]")))));
}
Object.assign(window, {
  SiteHeader,
  SiteFooter,
  SITE_LINKS
});
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/registry_site/SiteChrome.jsx", error: String((e && e.message) || e) }); }

__ds_ns.Badge = __ds_scope.Badge;

__ds_ns.Button = __ds_scope.Button;

__ds_ns.Icon = __ds_scope.Icon;

__ds_ns.IconButton = __ds_scope.IconButton;

__ds_ns.KeyHint = __ds_scope.KeyHint;

__ds_ns.Tag = __ds_scope.Tag;

__ds_ns.Dialog = __ds_scope.Dialog;

__ds_ns.Meter = __ds_scope.Meter;

__ds_ns.StatusDot = __ds_scope.StatusDot;

__ds_ns.Terminal = __ds_scope.Terminal;

__ds_ns.Toast = __ds_scope.Toast;

__ds_ns.Tooltip = __ds_scope.Tooltip;

__ds_ns.Checkbox = __ds_scope.Checkbox;

__ds_ns.Field = __ds_scope.Field;

__ds_ns.Input = __ds_scope.Input;

__ds_ns.Radio = __ds_scope.Radio;

__ds_ns.Select = __ds_scope.Select;

__ds_ns.Switch = __ds_scope.Switch;

__ds_ns.Panel = __ds_scope.Panel;

__ds_ns.StatusBar = __ds_scope.StatusBar;

__ds_ns.Table = __ds_scope.Table;

__ds_ns.Tabs = __ds_scope.Tabs;

__ds_ns.Toolbar = __ds_scope.Toolbar;

__ds_ns.ToolbarSpacer = __ds_scope.ToolbarSpacer;

__ds_ns.ToolbarSep = __ds_scope.ToolbarSep;

})();
