import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: ["class"],
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        border: "hsl(222 20% 18%)",
        input: "hsl(222 20% 18%)",
        ring: "hsl(172 66% 40%)",
        background: "hsl(222 47% 6%)",
        foreground: "hsl(210 40% 96%)",
        primary: {
          DEFAULT: "hsl(172 66% 40%)",
          foreground: "hsl(222 47% 6%)",
        },
        muted: {
          DEFAULT: "hsl(222 30% 12%)",
          foreground: "hsl(215 20% 65%)",
        },
        card: {
          DEFAULT: "hsl(222 40% 8%)",
          foreground: "hsl(210 40% 96%)",
        },
        destructive: {
          DEFAULT: "hsl(0 72% 51%)",
          foreground: "hsl(210 40% 98%)",
        },
      },
      borderRadius: {
        lg: "0.75rem",
        md: "0.5rem",
        sm: "0.375rem",
      },
      fontFamily: {
        sans: ["var(--font-sans)", "system-ui", "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [require("tailwindcss-animate")],
};

export default config;
