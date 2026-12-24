/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      fontFamily: {
        mono: ['"JetBrains Mono"', 'monospace'],
        sans: ['"DM Sans"', 'sans-serif'],
      },
      colors: {
        bg: {
          950: '#070b12',
          900: '#0d1117',
          800: '#131a24',
          700: '#1a2333',
          600: '#1f2d42',
        },
        accent: {
          DEFAULT: '#00d4ff',
          dim:     '#00a8cc',
          glow:    '#00d4ff33',
        },
        danger:  { DEFAULT: '#ff3b5c', dim: '#cc2f4a', glow: '#ff3b5c33' },
        warn:    { DEFAULT: '#ffb300', dim: '#cc8f00', glow: '#ffb30033' },
        ok:      { DEFAULT: '#00e676', dim: '#00b85e', glow: '#00e67633' },
        purple:  { DEFAULT: '#9c6fff', dim: '#7c56cc', glow: '#9c6fff33' },
      },
      boxShadow: {
        accent: '0 0 20px #00d4ff33',
        danger: '0 0 20px #ff3b5c33',
        ok:     '0 0 20px #00e67633',
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4,0,0.6,1) infinite',
        'fade-in':    'fadeIn 0.3s ease-out',
        'slide-in':   'slideIn 0.3s ease-out',
      },
      keyframes: {
        fadeIn:  { from: { opacity: 0 }, to: { opacity: 1 } },
        slideIn: { from: { opacity: 0, transform: 'translateY(8px)' }, to: { opacity: 1, transform: 'translateY(0)' } },
      },
    },
  },
  plugins: [],
}
