/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      colors: {
        aegis: {
          ink: "#09090b",
          accent: "#0284c7",
          accentHover: "#0369a1",
          accentLight: "#e0f2fe",
          warning: "#d97706",
          danger: "#dc2626",
          success: "#059669",
        },
      },
    },
  },
  plugins: [],
};
