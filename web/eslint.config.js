import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "node_modules"] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    files: ["**/*.{ts,tsx}"],
    rules: {
      "no-restricted-properties": [
        "error",
        { object: "window", property: "localStorage", message: "Tokens and data stay in memory." },
        { object: "window", property: "sessionStorage", message: "Tokens and data stay in memory." },
      ],
      "no-restricted-globals": [
        "error",
        { name: "localStorage", message: "Tokens and data stay in memory." },
        { name: "sessionStorage", message: "Tokens and data stay in memory." },
      ],
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "Server text is untrusted; render it as text.",
        },
        {
          selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
          message: "Server text is untrusted; render it as text.",
        },
      ],
    },
  },
  {
    // Tests inspect web storage to prove nothing was persisted.
    files: ["**/*.test.{ts,tsx}"],
    rules: { "no-restricted-properties": "off", "no-restricted-globals": "off" },
  },
);
