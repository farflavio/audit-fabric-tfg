import { createContext, useContext, useEffect, useState } from 'react'

const THEME_KEY = 'sp_theme'
const ThemeContext = createContext(null)

export const THEMES = {
  fabric: { label: 'Audit Fabric', accent: '#42dfed' },
  executive: { label: 'Ejecutivo', accent: '#4f9cf9' },
  cyber: { label: 'Cyber', accent: '#00d4ff' },
  ember: { label: 'Ember', accent: '#ff7a18' },
  forest: { label: 'Forest', accent: '#40d97b' },
  graphite: { label: 'Graphite', accent: '#38bdf8' },
  violet: { label: 'Violet', accent: '#a78bfa' },
  crimson: { label: 'Crimson', accent: '#fb7185' },
  terminal: { label: 'Terminal', accent: '#22c55e' },
}

export function ThemeProvider({ children }) {
  const [theme, setTheme] = useState(() => localStorage.getItem(THEME_KEY) || 'fabric')

  useEffect(() => {
    const selected = THEMES[theme] ? theme : 'fabric'
    document.body.dataset.theme = selected
    document.documentElement.style.colorScheme = 'dark'
    localStorage.setItem(THEME_KEY, selected)
  }, [theme])

  return <ThemeContext.Provider value={{ theme, setTheme, themes: THEMES }}>{children}</ThemeContext.Provider>
}

export function useTheme() {
  const ctx = useContext(ThemeContext)
  if (!ctx) throw new Error('useTheme debe usarse dentro de ThemeProvider')
  return ctx
}
