/// <reference lib="dom" />
import { SignInClient } from "../../client/src/index.js";

const auth = new SignInClient({
  url: "http://127.0.0.1:3840",
  storage: window.localStorage,
});
const app = `${window.location.origin}/`;

function find(id: string): HTMLElement {
  const element = document.getElementById(id);
  if (element === null) throw new Error(`The page has no #${id}.`);
  return element;
}

const status = find("status");
const signIn = find("sign-in");
const signOut = find("sign-out");

async function show(): Promise<void> {
  const session = await auth.session();
  status.textContent = session
    ? `Signed in as ${session.user.email}.`
    : "Not signed in.";
  signIn.hidden = session !== undefined;
  signOut.hidden = session === undefined;
}

signIn.addEventListener("click", async () => {
  window.location.assign(await auth.pageUrl({ redirectTo: app }));
});
signOut.addEventListener("click", async () => {
  await auth.signOut();
  await show();
});

if (window.location.search !== "") {
  await auth.finishRedirect(window.location.href);
  window.history.replaceState(null, "", app);
}
await show();
