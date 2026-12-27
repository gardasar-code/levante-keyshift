const DIAGRAM_COLORS = {
  light: { text: '#1d1d1f', line: '#86868b', node: '#ffffff', border: '#d2d2d7', group: '#f5f5f7', label: '#ffffff', accent: '#0b62dc' },
  dark: { text: '#f5f5f7', line: '#7c7c80', node: '#2c2c2e', border: '#3a3a3c', group: '#1c1c1e', label: '#000000', accent: '#5cb8ff' },
}

export default {
  // Light until the reader chooses otherwise, as on the landing page. Both keep the choice under the same name in localStorage.
  defaultTheme: 'light',

  // Search splits words by the rules of both documentation languages.
  lunrLanguages: ['en', 'ru'],

  // DocFX reads this again when the reader changes the theme.
  get mermaid() {
    const narrow = window.innerWidth < 600
    const color = DIAGRAM_COLORS[document.documentElement.dataset.bsTheme] ?? DIAGRAM_COLORS.light
    return {
      theme: 'base',
      look: 'classic',
      themeVariables: {
        fontFamily: '-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif',
        fontSize: '16px',
        textColor: color.text,
        lineColor: color.line,
        primaryColor: color.node,
        primaryTextColor: color.text,
        primaryBorderColor: color.border,
        clusterBkg: color.group,
        clusterBorder: color.accent,
        titleColor: color.accent,
        edgeLabelBackground: color.label,
      },
      themeCSS: '.node rect, .cluster rect { rx: 12px; ry: 12px; } .edgePath path, .flowchart-link { stroke-width: 1.5px; } .cluster-label { font-weight: 500; }',
      flowchart: { curve: 'basis', padding: narrow ? 8 : 14, nodeSpacing: narrow ? 14 : 40, rankSpacing: 40, wrappingWidth: 260, subGraphTitleMargin: { top: 10, bottom: 10 } },
    }
  },
}
