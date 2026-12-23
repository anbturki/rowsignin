import page from "./index.html";

Bun.serve({ port: 3843, development: false, routes: { "/": page } });
