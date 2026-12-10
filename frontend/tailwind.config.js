/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#050b16",
        panel: "#0b1526",
        panelAlt: "#111f36",
      },
    },
  },
  plugins: [],
};
