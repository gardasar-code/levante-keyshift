const DIAGRAM_COLORS = {
  light: { text: '#15162e', line: '#7d82a8', node: '#ffffff', border: '#c3c7e0', group: '#eeeffb', label: '#f8f8fc', accent: '#2436e8' },
  dark: { text: '#e4e6f5', line: '#8a90bd', node: '#1a1c38', border: '#454a7c', group: '#171930', label: '#12132a', accent: '#9aa8ff' },
}

// Mermaid measures the text before it draws, so the font has to be there first.
if (document.querySelector('code.lang-mermaid')) {
  await document.fonts.load('16px Onest', 'Aя').catch(() => {})
}

export default {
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
        fontFamily: 'Onest, system-ui, sans-serif',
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
