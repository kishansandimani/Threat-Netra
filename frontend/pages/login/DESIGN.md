---
name: Cyber Prismatic Light
colors:
  surface: '#faf8ff'
  surface-dim: '#d2d9f4'
  surface-bright: '#faf8ff'
  surface-container-lowest: '#ffffff'
  surface-container-low: '#f2f3ff'
  surface-container: '#eaedff'
  surface-container-high: '#e2e7ff'
  surface-container-highest: '#dae2fd'
  on-surface: '#131b2e'
  on-surface-variant: '#4a4455'
  inverse-surface: '#283044'
  inverse-on-surface: '#eef0ff'
  outline: '#7b7487'
  outline-variant: '#ccc3d8'
  surface-tint: '#732ee4'
  primary: '#630ed4'
  on-primary: '#ffffff'
  primary-container: '#7c3aed'
  on-primary-container: '#ede0ff'
  inverse-primary: '#d2bbff'
  secondary: '#b4136d'
  on-secondary: '#ffffff'
  secondary-container: '#fd56a7'
  on-secondary-container: '#600037'
  tertiary: '#005479'
  on-tertiary: '#ffffff'
  tertiary-container: '#006d9c'
  on-tertiary-container: '#cfe9ff'
  error: '#ba1a1a'
  on-error: '#ffffff'
  error-container: '#ffdad6'
  on-error-container: '#93000a'
  primary-fixed: '#eaddff'
  primary-fixed-dim: '#d2bbff'
  on-primary-fixed: '#25005a'
  on-primary-fixed-variant: '#5a00c6'
  secondary-fixed: '#ffd9e4'
  secondary-fixed-dim: '#ffb0cd'
  on-secondary-fixed: '#3e0022'
  on-secondary-fixed-variant: '#8c0053'
  tertiary-fixed: '#c9e6ff'
  tertiary-fixed-dim: '#89ceff'
  on-tertiary-fixed: '#001e2f'
  on-tertiary-fixed-variant: '#004c6e'
  background: '#faf8ff'
  on-background: '#131b2e'
  surface-variant: '#dae2fd'
typography:
  headline-xl:
    fontFamily: Plus Jakarta Sans
    fontSize: 44px
    fontWeight: '800'
    lineHeight: 52px
    letterSpacing: -0.03em
  headline-xl-mobile:
    fontFamily: Plus Jakarta Sans
    fontSize: 30px
    fontWeight: '800'
    lineHeight: 38px
    letterSpacing: -0.02em
  headline-lg:
    fontFamily: Plus Jakarta Sans
    fontSize: 32px
    fontWeight: '700'
    lineHeight: 40px
    letterSpacing: -0.02em
  headline-lg-mobile:
    fontFamily: Plus Jakarta Sans
    fontSize: 24px
    fontWeight: '700'
    lineHeight: 32px
    letterSpacing: -0.015em
  headline-md:
    fontFamily: Plus Jakarta Sans
    fontSize: 22px
    fontWeight: '700'
    lineHeight: 28px
    letterSpacing: -0.01em
  headline-sm:
    fontFamily: Plus Jakarta Sans
    fontSize: 18px
    fontWeight: '600'
    lineHeight: 24px
    letterSpacing: -0.005em
  body-lg:
    fontFamily: Plus Jakarta Sans
    fontSize: 16px
    fontWeight: '400'
    lineHeight: 24px
  body-md:
    fontFamily: Plus Jakarta Sans
    fontSize: 14px
    fontWeight: '400'
    lineHeight: 20px
  body-sm:
    fontFamily: Plus Jakarta Sans
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
  label-lg:
    fontFamily: JetBrains Mono
    fontSize: 13px
    fontWeight: '600'
    lineHeight: 18px
    letterSpacing: 0.02em
  label-md:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: '500'
    lineHeight: 16px
    letterSpacing: 0.04em
  label-sm:
    fontFamily: JetBrains Mono
    fontSize: 10px
    fontWeight: '600'
    lineHeight: 14px
    letterSpacing: 0.06em
rounded:
  sm: 0.25rem
  DEFAULT: 0.5rem
  md: 0.75rem
  lg: 1rem
  xl: 1.5rem
  full: 9999px
spacing:
  gutter: 1.25rem
  gutter-desktop: 1.5rem
  margin: 1rem
  margin-tablet: 2rem
  margin-desktop: 2.5rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 1rem
  space-lg: 1.5rem
  space-xl: 2.5rem
---

## Brand & Style

This design system establishes a high-precision, tactical cyber intelligence environment cast in a pristine, crystalline light mode. Moving away from traditional dark-mode terminal clichés, it channels the aesthetic of aerospace glass cockpits and advanced threat research laboratories: hyper-clean, ultra-legible, and luminous. 

The visual personality balances high-velocity precision with a modern, radiant flair. Crisp white and pearl-surfaced workspaces are punctuated by vivid amethyst vectors and cyber-magenta signals. The mood is analytical, authoritative, and sharp, evoking flawless vigilance, cryptographic clarity, and state-of-the-art technological craftsmanship.

## Colors

The palette transforms data telemetry into intuitive visual hierarchies across gleaming surfaces:

- **Primary (`#7c3aed`)**: Electric Amethyst serves as the primary system driver. Used for active navigation anchors, primary system calls, interactive telemetry nodes, and cryptographic focus rings. Supported by `#8b5cf6` for interactive hover and soft gradient sweeps.
- **Secondary (`#ec4899`)**: Cyber Pink delivers immediate cognitive alerts, critical vulnerability vectors, active exploits, and live anomaly highlights. Supported by `#f43f5e` for lethal severity markers.
- **Tertiary (`#0ea5e9`)**: Deep Sky Blue handles passive telemetry feeds, verified secure endpoints, and neutral systemic status indicators.
- **Neutral (`#0f172a`)**: Deep Obsidian Slate provides uncompromising contrast for dense typography, data tables, and structural lines, cascading down to `#334155` for secondary meta text and `#64748b` for inactive metrics.
- **Canvas & Surface Architecture**: Base canvas uses `#f8f9fc`, shifting inward through soft lavender-pearl `#f1f3f9` container tiers, anchored by `#ffffff` for floating interactive dossiers.

## Typography

The type scale combines **Plus Jakarta Sans** for structural clarity and UI legibility with **JetBrains Mono** for forensic artifacts, threat indicators, hashes, network signatures, and metadata tags.

- **Headlines**: Geometric, high-density, and confident. High negative tracking (-0.02em to -0.03em) binds wide monitors and command consoles.
- **Body**: Neutral, open aperture layout ensures dense analytical prose remains legible during prolonged triage sessions.
- **Telemetry & Labels**: JetBrains Mono enforces columnar alignment for raw payloads, IP tracking, timestamps, and confidence scores. Use uppercase transformations with wide tracking for `label-sm` status flags.

## Layout & Spacing

The layout is built upon a high-density 12-column responsive fluid grid designed for multi-panel threat monitoring consoles and analytical dashboards.

- **Desktop (1440px+)**: 12-column layout with fixed collapsable utility sidebars, 24px gutters, and 40px outer margins. Supports side-by-side incident triage, live log streaming, and graph topology maps.
- **Tablet (768px - 1439px)**: 8-column layout with 20px gutters and 32px outer canvas margins. Multi-pane panels collapse into tabbed inspector rails.
- **Mobile (< 768px)**: 4-column layout with 16px gutters and 16px canvas margins. Secondary metadata sheets transform into bottom drawers.
- **Rhythm**: All interactive gaps, grid paddings, and component alignments strictly increment on a 4px/8px metric baseline.

## Elevation & Depth

Visual hierarchy relies on crystalline layered surfaces, frosted glass interfaces, and prismatic ambient shadows rather than stark heavy drops:

- **Level 0 (Canvas Base)**: Flat `#f8f9fc` pearl backdrop with an ultra-subtle ambient mesh gradient of `#f1f3f9` and `rgba(124, 58, 237, 0.03)`.
- **Level 1 (Data Cards & Workspaces)**: Opaque `#ffffff` surfaces bordered with crisp, low-contrast structural strokes (`#e2e8f0`). Grounded with an ambient diffused shadow: `0 1px 3px rgba(15, 23, 42, 0.04), 0 6px 16px rgba(124, 58, 237, 0.04)`.
- **Level 2 (Glass Overlays & Hover Triggers)**: Translucent white surfaces (`rgba(255, 255, 255, 0.85)`) paired with `backdrop-filter: blur(12px)` and a dynamic boundary of `rgba(124, 58, 237, 0.15)`. Shadow: `0 10px 25px -5px rgba(124, 58, 237, 0.08), 0 8px 10px -6px rgba(15, 23, 42, 0.04)`.
- **Level 3 (Modal Alerts & Command Palette)**: Deep focal layers framed by frosted scrims (`rgba(15, 23, 42, 0.25)` with 8px blur). Shadow: `0 25px 50px -12px rgba(124, 58, 237, 0.18)`.

## Shapes

The design system standardizes on **Rounded (Level 2)** geometry:
- Standard interactive elements (buttons, text inputs, table row groupings, telemetry cells) use `0.5rem` (8px).
- Structural containers (cards, intelligence dossiers, telemetry graphs) scale up to `rounded-lg` (`1rem` / 16px).
- Top-level modals and drawer envelopes adopt `rounded-xl` (`1.5rem` / 24px).
- Live status tags, MITRE ATT&CK badges, and alert counters maintain full pill-shaped radiuses (`9999px`) to create clear geometric contrast against modular data grids.

## Components

### Buttons
- **Primary**: Solid `#7c3aed` fill with `#ffffff` text, transitioning on hover to `#8b5cf6` with a soft purple shadow (`0 4px 14px rgba(124, 58, 237, 0.35)`). Active state applies a subtle 0.98 scale.
- **Secondary (Cyber Highlight)**: Solid `#ec4899` fill with `#ffffff` text, used exclusively for primary threat actions (e.g., "Isolate Host", "Block Subnet").
- **Glass / Outline**: Surface of `rgba(255, 255, 255, 0.8)` with a `1px` border of `rgba(124, 58, 237, 0.2)` and `#0f172a` text. On hover, background shifts to `rgba(124, 58, 237, 0.05)` with a `#7c3aed` border.
- **Ghost**: Transparent fill, `#334155` text, shifting to `#7c3aed` text and `#f1f3f9` background on hover.

### Threat Chips & Badges
- Built with `JetBrains Mono` at `label-sm` or `label-md` within full-pill contours.
- **Critical / Exploit**: Translucent cyber-pink wash (`rgba(236, 72, 153, 0.1)`) with `#ec4899` text, bounded by `1px solid rgba(236, 72, 153, 0.25)`.
- **Medium / Neutral**: Translucent amethyst wash (`rgba(124, 58, 237, 0.08)`) with `#7c3aed` text and `1px solid rgba(124, 58, 237, 0.2)`.
- **Secure / Verified**: Translucent emerald wash (`rgba(16, 185, 129, 0.08)`) with `#059669` text.

### Form Inputs & Query Fields
- Background is crisp `#ffffff` with a `1px` boundary of `#e2e8f0`.
- **Active / Focus**: Border shifts instantly to `#7c3aed` accompanied by a frosted focus halo: `0 0 0 3px rgba(124, 58, 237, 0.15)`.
- Text color is `#0f172a` with placeholder text in `#94a3b8`.
- Threat query bars incorporate monospace prefixes (`[query]:`) highlighted in `#7c3aed`.

### Checkboxes & Toggle Switches
- Checkboxes: 18x18px squares with 4px border radius. Unchecked: `1.5px` border of `#cbd5e1`. Checked: Solid `#7c3aed` fill with a sharp white checkmark.
- Switches: Track styled with `#e2e8f0` (active: `#7c3aed`), knob in pristine white with a `0 2px 4px rgba(15, 23, 42, 0.15)` drop shadow.

### Cards & Intelligence Dossiers
- Triple-layered structure: Base `#ffffff` container, subtle top border highlight using `linear-gradient(90deg, #7c3aed 0%, #ec4899 100%)` at 2px height, and `rgba(124, 58, 237, 0.08)` border.
- Headers are spaced with `space-md` padding and feature high-contrast `headline-sm` titles paired with monospace asset tags.

### Specialized Incident Graph Nodes
- Radial interactive nodes set within 1px glassy borders (`rgba(124, 58, 237, 0.2)`), displaying real-time pulse halos via subtle animated keyframe ripples tinted to either `#7c3aed` (benign) or `#ec4899` (compromised).