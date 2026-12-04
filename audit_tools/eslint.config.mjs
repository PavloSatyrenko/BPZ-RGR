import security from "../local_infra/node_modules/eslint-plugin-security/index.js";

export default [
  {
    files: ["**/*.js"],
    ignores: ["**/node_modules/**", "**/app/assets/vendor/**"],
    languageOptions: {
      ecmaVersion: 2020,
      sourceType: "commonjs"
    },
    plugins: {
      security
    },
    rules: {
      ...security.configs.recommended.rules
    }
  }
];
