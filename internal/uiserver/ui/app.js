(() => {
  "use strict";

  // The startup link carries a one-time token. Exchange it for the session
  // token, which sessionStorage keeps for this tab and this port only, so a
  // refresh stays signed in and no other local server ever receives it.
  const SESSION_KEY = "sm-session";
  const signedIn = (async () => {
    const token = new URLSearchParams(location.search).get("token");
    if (!token) return;
    history.replaceState({}, "", "/" + location.hash);
    const res = await fetch("/api/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    const data = await res.json(); // read even on failure, or the request stays open
    if (res.ok) sessionStorage.setItem(SESSION_KEY, data.session);
  })().catch(() => {});

  async function authFetch(path, options = {}) {
    await signedIn;
    return fetch(path, {
      ...options,
      credentials: "omit",
      headers: { ...(options.headers || {}), Authorization: "Bearer " + (sessionStorage.getItem(SESSION_KEY) || "") },
    });
  }

  const $ = (id) => document.getElementById(id);
  const views = {
    recovery: ["Recovery", "Local encrypted backups. No cloud storage."],
    secrets: ["Secrets", "One vault, available across your agents."],
    agents: ["Agents", "Connect the MCP server to the harnesses on this Mac."],
    scan: ["Leak scan", "Find plaintext copies of the secrets in your vault."],
    audit: ["Audit", "Secret access and changes. Names only."],
  };
  const state = {
    data: null,
    agents: null,
    view: "secrets",
    filter: "",
    formMode: "value",
    kind: "secret",
    scope: "global",
    sheet: null,
    busy: false,
    opener: null,
  };

  // Brand marks for detected harnesses (Simple Icons / game-icons, rendered inline).
  const AGENT_LOGOS = {
    opencode: { bg: "#111214", path: "M22 24H2V0h20zM17 4.8H7v14.4h10z" },
    claude: {
      bg: "#D97757",
      path: "m4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z",
    },
    "claude-desktop": { bg: "#D97757", path: "" },
    cursor: {
      bg: "#0F0F0F",
      path: "M11.503.131 1.891 5.678a.84.84 0 0 0-.42.726v11.188c0 .3.162.575.42.724l9.609 5.55a1 1 0 0 0 .998 0l9.61-5.55a.84.84 0 0 0 .42-.724V6.404a.84.84 0 0 0-.42-.726L12.497.131a1.01 1.01 0 0 0-.996 0M2.657 6.338h18.55c.263 0 .43.287.297.515L12.23 22.918c-.062.107-.229.064-.229-.06V12.335a.59.59 0 0 0-.295-.51l-9.11-5.257c-.109-.063-.064-.23.061-.23",
    },
    hermes: {
      bg: "#0D1117",
      viewBox: "0 0 512 512",
      path: "M202.412 21.06c-2.189.065-4.715.577-7.795 1.643C149.244 38.411 80.172 79.747 18.965 98.262c10.858 6.727 22.689 12.663 34.941 17.37c13.696-6.286 27.073-12.537 38.414-18.808c13.887-7.678 24.612-15.672 29.078-22.199l13.204 9.035c-7.33 10.712-19.785 19.009-34.54 27.166c-7.337 4.057-15.276 8.01-23.468 11.904c7.515 1.809 15.064 3.09 22.533 3.707q5.068.419 10.057.456c15.845-9.826 30.838-22.51 35.67-31.631l14.138 7.488c-3.464 6.54-8.679 12.826-14.933 18.695c15.63-5.498 29.79-15.436 41.54-31.103l7.235-9.647l6.076 10.416c4.704 8.064 11.043 14.811 18.235 20.618c5.332-.816 10.034-1.374 14.855-1.649V79.084c-9.7-7.317-16-18.93-16-31.941a39.6 39.6 0 0 1 3.068-15.305c-2.539-3.553-5.16-6.348-7.793-8.072c-2.172-1.423-4.325-2.385-6.941-2.643a16 16 0 0 0-1.922-.063m106.258 0q-.513.014-1.004.063c-2.616.258-4.769 1.22-6.941 2.643c-2.634 1.724-5.254 4.52-7.793 8.072A39.6 39.6 0 0 1 296 47.143c0 13.011-6.3 24.624-16 31.941v30.996c5.003.289 10.454.932 14.855 1.649c7.192-5.807 13.531-12.554 18.235-20.618l6.076-10.416l7.234 9.647c11.75 15.667 25.911 25.605 41.541 31.103c-6.254-5.869-11.47-12.155-14.933-18.695l14.138-7.488c4.832 9.122 19.825 21.805 35.67 31.63a134 134 0 0 0 10.057-.454c7.47-.619 15.018-1.9 22.533-3.708c-8.192-3.894-16.131-7.847-23.469-11.904c-14.754-8.157-27.208-16.454-34.539-27.166l13.204-9.035c4.466 6.527 15.19 14.521 29.078 22.2c11.34 6.27 24.718 12.52 38.414 18.808c12.252-4.708 24.083-10.644 34.941-17.371c-61.207-18.515-130.279-59.85-175.652-75.559c-3.52-1.219-6.317-1.711-8.713-1.642zM256 24c-13.35 0-24 10.65-24 24s10.65 24 24 24s24-10.65 24-24s-10.65-24-24-24m-8 62.332v24.64c2.793.606 5.759 1.61 8 2.89c2.681-1.483 5.28-2.266 8-2.89v-24.64c-2.587.53-5.263.81-8 .81s-5.413-.28-8-.81m-12.547 39.654a76 76 0 0 0-4.674.2c-12.862.942-28.802 5.08-35.353 8.185c-14.907 7.066-21.148 13.791-24.215 19.988c-3.067 6.198-3.211 12.802-3.211 20.784c0 9.333 4.299 16.218 12.146 22.812s19.157 12.141 30.8 16.75c21.493 11.283 44.162 22.942 62.048 35.984c4.915 3.475 11.183 5.658 15.998 8.178c4.717-4.959 7.008-9.53 7.008-13.724c0-2.5-.667-5.262-1.893-8.182c-12.214-23.082-35.176-34.215-59.312-47.52l-.057.063c-10.371-4.023-20.014-6.361-26.738-6.361l-3.578-15.157c15.833-7.916 27.435-14.553 34.338-20.877c6.756-6.188 9.266-11.253 9.209-19.312c-4.007-1.756-8.557-1.851-12.516-1.81zm41.094 0c-4.174.141-9.299.064-12.516 1.81c-.057 8.06 2.453 13.125 9.21 19.313c6.902 6.324 18.504 12.961 34.337 20.877L304 183.143c-7.963 0-20.012 3.269-32.525 8.744c10.05 6.432 19.599 13.926 27.498 23.611c.695-.268 1.387-.518 2.082-.793c11.642-4.609 22.95-10.156 30.799-16.75C339.7 191.361 344 184.475 344 175.143c0-7.982-.144-14.586-3.21-20.784c-3.068-6.197-9.309-12.922-24.216-19.988c-6.55-3.105-22.491-7.243-35.353-8.185a76 76 0 0 0-4.674-.2M256 151.77a49.3 49.3 0 0 1-6.434 7.138c-.508.466-1.035.926-1.566 1.383v17.15a160 160 0 0 1 8.008 3.92a164 164 0 0 1 7.992-3.92v-17.15a68 68 0 0 1-1.566-1.383A49.3 49.3 0 0 1 256 151.77m-37.537 83.896c-1.594 3.4-2.463 6.61-2.463 9.477c0 4.833 3.03 10.165 9.322 16.015s15.368 11.666 24.686 17.06c9.318 5.395 18.832 10.38 26.472 15.339c3.82 2.48 7.189 4.92 9.995 7.81S292 307.976 292 313.143c0 4.25-2.151 8.289-4.693 10.804c-2.543 2.516-5.357 4.063-8.274 5.467c-2.293 1.104-4.71 2.104-7.16 3.098c6.558 4.82 12.595 10.053 17.467 15.232c2.72-1.247 5.468-2.497 8.181-3.807c6.982-3.37 13.564-7.126 17.93-11.242c4.367-4.115 6.549-7.97 6.549-13.552c0-9.945-3.598-17.446-9.586-24.297c-5.988-6.852-14.492-12.712-23.363-17.746c-8.87-5.035-17.995-9.213-25.438-13.438c-3.721-2.112-7.045-4.194-9.908-6.88c-.146-.138-.29-.291-.435-.434c-10.483-7.04-23.998-15.262-34.807-20.682m2.406 42.647c-8.107 4.759-15.766 10.22-21.283 16.533c-5.988 6.85-9.586 14.352-9.586 24.297c0 5.583 2.182 9.437 6.549 13.552c4.366 4.116 10.948 7.872 17.93 11.243c2.64 1.274 5.3 2.493 7.94 3.708c19.051 9.787 36.7 19.107 53.985 23.813c4.034-1.373 4.848-5.133 3.936-9.729c-14.856-14.943-29.808-23.803-47.373-32.316c-2.917-1.404-5.731-2.951-8.274-5.467S220 317.393 220 313.143c0-5.167 2.72-8.885 5.525-11.776s6.174-5.33 9.995-7.81a158 158 0 0 1 4.373-2.721c-6.53-3.83-13.092-7.935-19.024-12.524zM256 299.998c-2.85 1.615-5.56 3.17-8 4.64v13.602c.75.346 1.504.714 2.258 1.082c1.845.76 3.75 1.558 5.74 2.461c2.81-1.274 5.521-2.389 8.002-3.388v-13.756a337 337 0 0 0-8-4.641m-17.795 73.816c.588 4.245 2.564 8.12 5.824 12.147c3.933 4.857 9.67 9.59 15.723 14.059s12.365 8.641 17.643 13.166c5.277 4.524 10.605 9.79 10.605 17.957c0 9.9-5.82 17.934-12.969 27s-16.35 18.536-25.51 27.273c-2.047 1.953-3.986 3.667-6.005 5.53c8.23-4.31 16.77-9.533 24.816-15.385C290.729 459.27 308 437.905 308 423.143c0-4.467-1.67-8.043-4.982-11.957s-8.27-7.772-13.592-11.48c-5.322-3.71-10.947-7.234-15.762-11.368a56 56 0 0 1-1.666-1.494c-12.987-3.453-23.893-8.06-33.793-13.03m-7.873 20.582c-2.574 1.786-5.2 3.527-7.758 5.31c-5.321 3.708-10.28 7.565-13.592 11.48c-3.311 3.914-4.982 7.49-4.982 11.957c0 7.314 3.964 16.342 11.316 25.61c6.386 8.05 15.135 16.148 24.827 23.481a385 385 0 0 0 5.076-4.976c-2.796-3.028-5.456-6.053-7.871-9.033C230.003 449.162 224 441.16 224 431.143c0-8.167 5.328-13.433 10.605-17.957c2.485-2.13 5.21-4.181 8.018-6.223c-3.918-3.258-7.718-6.846-11.027-10.934a53 53 0 0 1-1.264-1.633m25.662 22.666c-2.896 2.081-5.66 4.071-7.994 5.872v22.921a70 70 0 0 0 1.777 2.297c1.95 2.407 4.133 4.909 6.467 7.457c2.24-2.519 4.349-4.995 6.225-7.375c.536-.68 1.04-1.353 1.531-2.023v-23.277c-2.346-1.81-5.09-3.778-8.006-5.872",
    },
    codex: {
      bg: "#0F0F0F",
      path: "M22.2819 9.8211a5.9847 5.9847 0 0 0-.5157-4.9108 6.0462 6.0462 0 0 0-6.5098-2.9A6.0651 6.0651 0 0 0 4.9807 4.1818a5.9847 5.9847 0 0 0-3.9977 2.9 6.0462 6.0462 0 0 0 .7427 7.0966 5.98 5.98 0 0 0 .511 4.9107 6.051 6.051 0 0 0 6.5146 2.9001A5.9847 5.9847 0 0 0 13.2599 24a6.0557 6.0557 0 0 0 5.7718-4.2058 5.9894 5.9894 0 0 0 3.9977-2.9001 6.0557 6.0557 0 0 0-.7475-7.0729zm-9.022 12.6081a4.4755 4.4755 0 0 1-2.8764-1.0408l.1419-.0804 4.7783-2.7582a.7948.7948 0 0 0 .3927-.6813v-6.7369l2.02 1.1686a.071.071 0 0 1 .038.052v5.5826a4.504 4.504 0 0 1-4.4945 4.4944zm-9.6607-4.1254a4.4708 4.4708 0 0 1-.5346-3.0137l.142.0852 4.783 2.7582a.7712.7712 0 0 0 .7806 0l5.8428-3.3685v2.3324a.0804.0804 0 0 1-.0332.0615L9.74 19.9502a4.4992 4.4992 0 0 1-6.1408-1.6464zM2.3408 7.8956a4.485 4.485 0 0 1 2.3655-1.9728V11.6a.7664.7664 0 0 0 .3879.6765l5.8144 3.3543-2.0201 1.1685a.0757.0757 0 0 1-.071 0l-4.8303-2.7865A4.504 4.504 0 0 1 2.3408 7.872zm16.5963 3.8558L13.1038 8.364 15.1192 7.2a.0757.0757 0 0 1 .071 0l4.8303 2.7913a4.4944 4.4944 0 0 1-.6765 8.1042v-5.6772a.79.79 0 0 0-.407-.667zm2.0107-3.0231l-.142-.0852-4.7735-2.7818a.7759.7759 0 0 0-.7854 0L9.409 9.2297V6.8974a.0662.0662 0 0 1 .0284-.0615l4.8303-2.7866a4.4992 4.4992 0 0 1 6.6802 4.66zM8.3065 12.863l-2.02-1.1638a.0804.0804 0 0 1-.038-.0567V6.0742a4.4992 4.4992 0 0 1 7.3757-3.4537l-.142.0805L8.704 5.459a.7948.7948 0 0 0-.3927.6813zm1.0976-2.3654l2.602-1.4998 2.6069 1.4998v2.9994l-2.5974 1.4997-2.6067-1.4997Z",
    },
    deepseek: {
      bg: "#4D6BFE",
      path: "M23.748 4.651c-.254-.124-.364.113-.512.233-.051.04-.094.09-.137.137-.372.397-.806.657-1.373.626-.829-.046-1.537.214-2.163.848-.133-.782-.575-1.248-1.247-1.548-.352-.155-.708-.311-.955-.65-.172-.24-.219-.509-.305-.774-.055-.16-.11-.323-.293-.35-.2-.031-.278.136-.356.276-.313.572-.434 1.202-.422 1.84.027 1.436.633 2.58 1.838 3.393.137.094.172.187.129.323-.082.28-.18.553-.266.833-.055.179-.137.218-.328.14a5.5 5.5 0 0 1-1.737-1.179c-.857-.828-1.631-1.743-2.597-2.46a12 12 0 0 0-.689-.47c-.985-.957.13-1.743.387-1.836.27-.098.094-.433-.778-.428-.872.003-1.67.295-2.687.685a3 3 0 0 1-.465.136 9.6 9.6 0 0 0-2.883-.101c-1.885.21-3.39 1.1-4.497 2.622C.082 8.776-.231 10.854.152 13.02c.403 2.284 1.568 4.175 3.36 5.653 1.857 1.533 3.997 2.284 6.438 2.14 1.482-.085 3.132-.284 4.994-1.86.47.234.962.328 1.78.398.629.058 1.235-.031 1.705-.129.735-.155.684-.836.418-.961-2.155-1.004-1.682-.595-2.112-.926 1.095-1.295 2.768-3.598 3.284-6.733.05-.346.115-.834.108-1.114-.004-.171.035-.238.23-.257a4.2 4.2 0 0 0 1.545-.475c1.397-.763 1.96-2.016 2.093-3.517.02-.23-.004-.467-.247-.588M11.58 18.168c-2.088-1.642-3.101-2.183-3.52-2.16-.39.024-.32.472-.234.763.09.288.207.487.371.74.114.167.192.416-.113.603-.673.416-1.842-.14-1.897-.168-1.361-.801-2.5-1.86-3.301-3.306-.775-1.393-1.225-2.888-1.299-4.482-.02-.385.094-.522.477-.592a4.7 4.7 0 0 1 1.53-.038c2.131.311 3.946 1.264 5.467 2.774.868.86 1.525 1.887 2.202 2.89.72 1.066 1.494 2.082 2.48 2.915.348.291.626.513.892.677-.802.09-2.14.109-3.055-.615zm1.001-6.44a.306.306 0 0 1 .415-.287.3.3 0 0 1 .113.074.3.3 0 0 1 .086.214c0 .17-.136.307-.308.307a.303.303 0 0 1-.306-.307m3.11 1.596c-.2.081-.4.151-.591.16a1.25 1.25 0 0 1-.798-.254c-.274-.23-.47-.358-.551-.758a1.7 1.7 0 0 1 .015-.588c.07-.327-.007-.537-.238-.727-.188-.156-.426-.199-.689-.199a.6.6 0 0 1-.254-.078.253.253 0 0 1-.114-.358 1 1 0 0 1 .192-.21c.356-.202.767-.136 1.146.016.352.144.618.408 1.001.782.392.451.462.576.685.915.176.264.336.536.446.848.066.194-.02.353-.25.45",
    },
    gemini: {
      bg: "#8E75B2",
      path: "M11.04 19.32Q12 21.51 12 24q0-2.49.93-4.68.96-2.19 2.58-3.81t3.81-2.55Q21.51 12 24 12q-2.49 0-4.68-.93a12.3 12.3 0 0 1-3.81-2.58 12.3 12.3 0 0 1-2.58-3.81Q12 2.49 12 0q0 2.49-.96 4.68-.93 2.19-2.55 3.81a12.3 12.3 0 0 1-3.81 2.58Q2.49 12 0 12q2.49 0 4.68.96 2.19.93 3.81 2.55t2.55 3.81",
    },
    windsurf: {
      bg: "#0B100F",
      path: "M23.55 5.067c-1.2038-.002-2.1806.973-2.1806 2.1765v4.8676c0 .972-.8035 1.7594-1.7597 1.7594-.568 0-1.1352-.286-1.4718-.7659l-4.9713-7.1003c-.4125-.5896-1.0837-.941-1.8103-.941-1.1334 0-2.1533.9635-2.1533 2.153v4.8957c0 .972-.7969 1.7594-1.7596 1.7594-.57 0-1.1363-.286-1.4728-.7658L.4076 5.1598C.2822 4.9798 0 5.0688 0 5.2882v4.2452c0 .2147.0656.4228.1884.599l5.4748 7.8183c.3234.462.8006.8052 1.3509.9298 1.3771.313 2.6446-.747 2.6446-2.0977v-4.893c0-.972.7875-1.7593 1.7596-1.7593h.003a1.798 1.798 0 0 1 1.4718.7658l4.9723 7.0994c.4135.5905 1.05.941 1.8093.941 1.1587 0 2.1515-.9645 2.1515-2.153v-4.8948c0-.972.7875-1.7594 1.7596-1.7594h.194a.22.22 0 0 0 .2204-.2202v-4.622a.22.22 0 0 0-.2203-.2203Z",
    },
  };
  AGENT_LOGOS["claude-desktop"].path = AGENT_LOGOS.claude.path;

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value == null) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value);
    }
    for (const child of [].concat(children)) {
      if (child != null) node.append(child);
    }
    return node;
  }

  async function api(path, options = {}) {
    const res = await authFetch(path, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(data.error || res.statusText), { status: res.status });
    return data;
  }

  // ask replaces confirm() and prompt(), which the desktop shells do not show.
  // It resolves to null when dismissed, else to the entered text (or "").
  function ask({ title, text, action, danger = false, value = null }) {
    return new Promise((resolve) => {
      const input = value === null ? null
        : el("input", { "aria-label": title, value, autocomplete: "off", spellcheck: "false" });
      const dialog = el("dialog", { class: "ask", "aria-label": title }, [
        el("form", { method: "dialog" }, [
          el("h2", { text: title }),
          el("p", { text }),
          input,
          el("div", { class: "foot-actions" }, [
            el("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => dialog.close() }),
            el("button", { class: "btn " + (danger ? "danger" : "primary"), type: "submit", value: "ok", text: action }),
          ]),
        ]),
      ]);
      dialog.addEventListener("close", () => {
        dialog.remove();
        resolve(dialog.returnValue === "ok" ? (input ? input.value.trim() : "") : null);
      });
      document.body.append(dialog);
      dialog.showModal();
      if (input) input.select();
    });
  }

  function toast(message, action = null) {
    const node = el("div", { class: "toast", text: message });
    if (action) node.append(el("button", {class: "btn small ghost", type: "button", text: "Undo", onclick: async () => {
      try { await action(); node.remove(); } catch (err) { toast(err.message); }
    }}));
    $("toasts").append(node);
    requestAnimationFrame(() => node.classList.add("in"));
    setTimeout(() => {
      node.classList.remove("in");
      setTimeout(() => node.remove(), 200);
    }, action ? 10000 : 2600);
  }

  function shortPath(path) {
    if (!path) return "";
    // Home-relative for display; CSS ellipsis handles the rest and the title
    // attribute keeps the full path.
    return path.replace(/^(?:\/Users\/[^/]+|\/home\/[^/]+|\/root)(?=\/)/, "~");
  }

  function setView(name) {
    if (!views[name]) name = "secrets";
    state.view = name;
    history.replaceState({}, "", "/#" + name);
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.view === name;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    const [title, sub] = views[name];
    $("viewTitle").textContent = title;
    $("viewSub").textContent = sub;
    for (const key of Object.keys(views)) $(`view-${key}`).hidden = key !== name;
    $("searchWrap").hidden = name !== "secrets";
    $("addBtn").hidden = name !== "secrets";
    $("importBtn").hidden = name !== "secrets";
    if (name === "agents") loadAgents();
  }

  function renderUpdate(info) {
    const banner = $("updateBanner");
    if (!info || !info.available) {
      banner.hidden = true;
      return;
    }
    $("updateText").textContent = "Update available: v" + info.latest + " · you have " + info.current;
    $("updateLink").href = info.url || "https://github.com/karthikmprakash/agents-secret-manager/releases/latest";
    banner.hidden = false;
  }

  function skeletonSecrets() {
    const list = $("secretList");
    list.textContent = "";
    list.hidden = false;
    $("secretsEmpty").hidden = true;
    for (let i = 0; i < 5; i++) {
      list.append(el("div", { class: "skeleton" }, [
        el("span", { class: "dot" }),
        el("div", {}, [
          el("div", { class: "sk-bar", style: "width:" + (38 + i * 9) + "%" }),
          el("div", { class: "sk-bar short", style: "margin-top:6px" }),
        ]),
        el("div", { class: "sk-bar short", style: "width:72px" }),
      ]));
    }
  }

  async function loadState() {
    if (!state.data) skeletonSecrets();
    try {
      const data = await api("/api/state");
      state.data = data;
      renderUpdate(data.update);
      $("loadError").hidden = !data.vaultError;
      $("loadError").textContent = data.vaultError || "";
      $("onboarding").hidden = data.initialized || !!data.vaultError;
      $("addBtn").disabled = $("importBtn").disabled = $("emptyAdd").disabled = !data.initialized || !!data.vaultError;
      $("auditNotice").textContent = data.auditError || "Last 50 events. Entries record attempts, not proof of command success.";
      $("navCount").textContent = data.secrets.length ? String(data.secrets.length) : "";
      $("vaultPath").textContent = shortPath(data.vault);
      $("vaultPath").title = data.vault || "";
      const missing = data.secrets.filter((s) => s.status !== "present").length;
      $("vaultState").textContent = data.secrets.length
        ? missing ? missing + " missing" : data.secrets.length + (data.secrets.length === 1 ? " secret" : " secrets")
        : "vault empty";
      $("vaultDot").className = "dot " + (missing ? "warn" : "ok");
      if (!data.initialized || data.vaultError) {
        $("vaultState").textContent = data.vaultError ? "Vault unavailable" : "Not initialized";
        $("vaultDot").className = "dot warn";
      }

      const projectOpt = document.querySelector('#fScope option[value="project"]');
      projectOpt.disabled = !data.projectManifest;
      $("scopeNote").hidden = !!data.projectManifest;
      if (!data.projectManifest && state.scope === "project") setScope("global");

      renderSecrets();
      renderAudit();
    } catch (err) {
      $("loadError").textContent = err.status === 401 ? err.message : "Could not load the vault. " + err.message + ". Refresh to retry.";
      $("loadError").hidden = false;
      $("vaultState").textContent = "Unavailable";
      $("vaultDot").className = "dot warn";
      $("addBtn").disabled = $("importBtn").disabled = true;
      if (!state.data) { $("secretList").hidden = true; $("secretsEmpty").hidden = true; }
    }
  }

  function renderSecrets() {
    const list = $("secretList");
    const empty = $("secretsEmpty");
    const needle = state.filter.trim().toLowerCase();
    const secrets = (state.data?.secrets || []).filter((s) => [s.name, s.service || "", s.scope, s.sensitive ? "secret" : "config", s.status].some(value => value.toLowerCase().includes(needle)));

    list.textContent = "";
    if (!secrets.length) {
      list.hidden = true;
      empty.hidden = !state.data?.initialized || !!state.data?.vaultError;
      const filtered = needle.length > 0;
      empty.querySelector("h2").textContent = filtered ? "No matches" : "No secrets yet";
      empty.querySelector("p").textContent = filtered
        ? "Nothing matches “" + state.filter.trim() + "”."
        : "Add your first secret — global secrets are available in every folder and to every agent.";
      const code = empty.querySelector("code");
      code.hidden = filtered;
      code.textContent = "sm add --global AWS_ACCESS_KEY_ID";
      $("emptyAdd").hidden = filtered;
      $("emptyClear").hidden = !filtered;
      return;
    }

    list.hidden = false;
    empty.hidden = true;
    const groups = new Map();
    for (const secret of secrets) {
      const key = secret.service || "";
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(secret);
    }
    const groupKeys = Array.from(groups.keys()).sort((a, b) => (!a ? 1 : !b ? -1 : a.localeCompare(b)));
    const anyGroup = groupKeys.some((key) => key !== "");
    for (const key of groupKeys) {
      const members = groups.get(key);
      const section = el("section", { class: "secret-group", "aria-label": key || "Ungrouped" });
      if (key || anyGroup) {
        const head = el("header", { class: "group-head" }, [
          el("h2", { text: key || "Ungrouped" }),
          el("span", { class: "group-count", text: String(members.length) }),
        ]);
        if (key) {
          const add = el("button", {
            class: "group-add", type: "button",
            "aria-label": "Add a secret to " + key,
            title: "Add a secret to " + key,
          });
          add.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>';
          add.addEventListener("click", () => openAddSheet(key));

          // One disclosure per group, not a labeled button per scope. The
          // menu names the scope, so a group that spans scopes still has a
          // single control in its header.
          const groupMenu = el("details", { class: "menu-pop" });
          const summary = el("summary", {
            title: "Manage group", "aria-label": "Actions for the " + key + " group",
          });
          summary.innerHTML =
            '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/></svg>';
          const groupMenuList = el("div", { class: "menu" });
          const scopes = Array.from(new Set(members.map((s) => s.scope)));
          for (const scope of scopes) {
            groupMenuList.append(el("button", {
              type: "button",
              text: scopes.length > 1 ? "Manage " + scope + " group" : "Manage group",
              onclick: () => {
                groupMenu.open = false;
                openSheet("service", { name: key, service: key, scope });
                state.sheet.members = (state.data?.secrets || [])
                  .filter((s) => s.service === key && s.scope === scope)
                  .map((s) => s.name);
                $("sheetSub").textContent = "Rename this group for " + state.sheet.members.length + " " + scope + " entries, or clear the field to ungroup them. Values and references stay unchanged.";
              },
            }));
          }
          groupMenu.append(summary, groupMenuList);
          head.append(el("div", { class: "group-actions" }, [add, groupMenu]));
        }
        section.append(head);
      }
      const groupList = el("ul", { class: "list" });
      for (const secret of members) groupList.append(secretRow(secret));
      section.append(groupList);
      list.append(section);
    }
  }

  function secretRow(secret) {
    const present = secret.status === "present";
    const menu = el("details", { class: "menu-pop row-menu" });
    const summary = el("summary", { title: secret.ref, "aria-label": "Actions for " + secret.name });
    summary.innerHTML =
      '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/></svg>';
    const menuList = el("div", { class: "menu" });
    const item = (label, fn) =>
      el("button", { type: "button", text: label, onclick: () => { menu.open = false; fn(); } });
    menuList.append(item("Copy ref", () => copyRef(secret.name)));
    menuList.append(item(secret.service ? "Move to group…" : "Add to group…", () => openSheet("group", secret)));
    menuList.append(item("Rotate…", () => openSheet("rotate", secret)));
    menuList.append(item("Rename…", () => renameSecret(secret)));
    menuList.append(item("Delete…", () => deleteSecret(secret)));
    menu.append(summary, menuList);

    const chips = el("div", { class: "chips" }, [
      el("span", { class: "chip", text: secret.scope }),
      secret.sensitive === false ? el("span", { class: "chip", text: "config" }) : null,
      secret.transport !== "env"
        ? el("span", { class: "chip transport", text: secret.transport })
        : null,
      present ? null : el("span", { class: "chip warn", text: secret.status }),
    ]);

    const valueText = secret.preview || (secret.status === "missing" ? "not in vault" : "");
    const valueLine = el("div", {
      class: "secret-value" + (secret.sensitive === false ? " config-value" : " hint"),
      id: "value-" + secret.name,
      text: valueText,
      translate: "no",
    });

    // Reveal is a row action in a right-aligned group, so it never shifts the
    // value text and every eye in the list shares one column. The slot is
    // always rendered so the overflow menu stays put on every row.
    const revealSlot = el("div", { class: "reveal-slot" });
    if (secret.revealable) revealSlot.append(buildRevealButton(secret, valueLine));

    return el("li", { class: "secret" }, [
      el("span", { class: "dot " + (present ? "ok" : "warn"), title: present ? "present" : "missing" }),
      el("div", { class: "secret-main" }, [
        el("div", { class: "secret-name", text: secret.name, translate: "no" }),
        valueLine,
      ]),
      chips,
      el("div", { class: "secret-actions" }, [revealSlot, menu]),
    ]);
  }

  function buildRevealButton(secret, valueLine) {
    const openSVG = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.6"/></svg>';
    const closedSVG = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m3 3 18 18"/><path d="M10.6 6.2A10.8 10.8 0 0 1 12 6c6 0 9.5 6 9.5 6a17 17 0 0 1-2.2 2.9M6.2 6.2C3.9 7.8 2.5 12 2.5 12s3.5 6 9.5 6c1.3 0 2.5-.3 3.5-.7"/></svg>';
    const eye = el("button", {
      class: "reveal-value", type: "button",
      "aria-label": "Reveal value for " + secret.name,
      "aria-pressed": "false", title: "Reveal value",
    });
    eye.innerHTML = openSVG;
    let revealed = false;
    let hideTimer = null;
    const hide = () => {
      clearTimeout(hideTimer);
      valueLine.textContent = secret.preview || "••••";
      valueLine.classList.remove("revealed");
      eye.innerHTML = openSVG;
      eye.setAttribute("aria-label", "Reveal value for " + secret.name);
      eye.setAttribute("aria-pressed", "false");
      eye.title = "Reveal value";
      revealed = false;
    };
    eye.addEventListener("click", async () => {
      if (revealed) {
        hide();
        return;
      }
      try {
        const res = await api("/api/reveal", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: secret.name, scope: secret.scope }),
        });
        valueLine.textContent = res.value;
        valueLine.classList.add("revealed");
        eye.innerHTML = closedSVG;
        eye.setAttribute("aria-label", "Hide value for " + secret.name);
        eye.setAttribute("aria-pressed", "true");
        eye.title = "Hide value";
        revealed = true;
        clearTimeout(hideTimer);
        hideTimer = setTimeout(hide, 20000);
        toast("Value revealed for 20 seconds.");
      } catch (err) {
        toast(err.message);
      }
    });
    return eye;
  }

  async function renameSecret(secret) {
    const newName = await ask({
      title: "Rename " + secret.name,
      text: "The stored value is unchanged. Update sm://" + secret.name + " in any .env files.",
      action: "Rename", value: secret.name,
    });
    if (!newName || newName === secret.name) return;
    await changeEntry("/api/rename", { name: secret.name, newName, scope: secret.scope }, () => "Renamed to " + newName);
  }

  async function deleteSecret(secret) {
    const ok = await ask({
      title: "Delete " + secret.name + "?",
      text: "This removes the " + secret.scope + " entry and its stored value. It cannot be undone, and it does not revoke the credential with its provider.",
      action: "Delete", danger: true,
    });
    if (ok === null) return;
    await changeEntry("/api/remove", { name: secret.name, scope: secret.scope },
      (res) => res.kept ? "Entry removed. The value was kept: " + res.kept : "Deleted " + secret.name);
  }

  async function changeEntry(path, body, message) {
    try {
      const res = await api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      toast(message(res));
      await loadState();
    } catch (err) { toast(err.message); }
  }

  async function copyRef(name) {
    const ref = "sm://" + name;
    try { await navigator.clipboard.writeText(ref); toast("Copied " + ref); }
    catch { toast("Clipboard unavailable. Reference: " + ref); }
  }

  async function loadAgents(force = false) {
    if (state.agents && !force) return renderAgents();
    const list = $("agentList");
    list.textContent = "";
    for (let i = 0; i < 3; i++) {
      list.append(el("div", { class: "skeleton" }, [
        el("span", { class: "dot" }),
        el("div", {}, [el("div", { class: "sk-bar", style: "width:34%" })]),
        el("div", { class: "sk-bar short", style: "width:64px" }),
      ]));
    }
    try {
      state.agents = (await api("/api/agents")).agents;
      $("navAgents").textContent = state.agents.length ? String(state.agents.length) : "";
    } catch (err) {
      state.agents = [];
      toast("Could not detect agents: " + err.message);
    }
    renderAgents();
  }

  function renderAgents() {
    const list = $("agentList");
    list.textContent = "";
    const agents = state.agents || [];

    if (!agents.length) {
      list.append(el("div", { class: "empty-inline" }, [
        el("h3", { text: "No harnesses detected" }),
        el("p", { text: "Install OpenCode, Claude Code, Hermes, Cursor or Claude Desktop, then refresh." }),
      ]));
      $("wireAll").disabled = true;
      return;
    }

    $("wireAll").disabled = false;
    for (const agent of agents) list.append(agentRow(agent));
  }

  function agentMark(name) {
    const logo = AGENT_LOGOS[name];
    if (!logo) {
      return el("div", { class: "agent-mark", text: name.slice(0, 2).toUpperCase() });
    }
    const node = el("div", { class: "agent-mark logo" });
    node.style.background = logo.bg;
    node.innerHTML =
      '<svg viewBox="' + (logo.viewBox || "0 0 24 24") + '" aria-hidden="true"><path fill="#fff" d="' +
      logo.path +
      '"/></svg>';
    return node;
  }

  function agentRow(agent) {
    const wired = agent.status === "configured";
    const status = el("span", {
      class: "agent-status" + (wired ? " ok" : ""),
      text: agent.status || "Unknown",
    });
    const btn = el("button", { class: "btn small", type: "button", text: wired ? "Update config" : "Configure" });
    const removeBtn = el("button", { class: "btn small ghost", type: "button", text: "Remove" });
    removeBtn.disabled = agent.status === "not configured";

    removeBtn.addEventListener("click", async () => {
      if (await ask({ title: "Remove from " + agent.name + "?", text: "This deletes the sm MCP entry from its configuration.", action: "Remove", danger: true }) === null) return;
      removeBtn.disabled = true;
      removeBtn.textContent = "Removing…";
      try {
        const res = await api("/api/setup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ only: agent.name, remove: true }),
        });
        const result = (res.results || [])[0];
        if (!result || result.failed) {
          toast(result?.status || "Could not remove the configuration. Refresh to retry.");
          removeBtn.disabled = false;
        } else {
          agent.status = "not configured";
          status.textContent = "Not configured";
          status.className = "agent-status";
          btn.textContent = "Configure";
          toast(agent.name + ": sm entry removed. Restart the agent to apply.");
        }
      } catch (err) {
        toast(err.message);
        removeBtn.disabled = false;
      }
      removeBtn.textContent = "Remove";
    });

    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Configuring…";
      try {
        const res = await api("/api/setup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ only: agent.name }),
        });
        const result = (res.results || [])[0];
        if (!result || result.failed) {
          status.textContent = "Failed";
          status.className = "agent-status err";
          toast(result?.status || "No configuration result. Refresh to retry.");
        } else {
          agent.status = "configured";
          status.textContent = "Configured";
          status.className = "agent-status ok";
          removeBtn.disabled = false;
          toast(agent.name + ": configuration saved. Reconnect or restart the agent.");
        }
      } catch (err) {
        status.textContent = "Failed";
        status.className = "agent-status err";
        toast(err.message);
      }
      btn.disabled = false;
      btn.textContent = "Update config";
    });

    return el("div", { class: "agent" }, [
      agentMark(agent.name),
      el("div", {}, [
        el("div", { class: "agent-name", text: agent.name }),
        el("div", { class: "agent-detail", text: agent.detail }),
      ]),
      status,
      btn,
      removeBtn,
    ]);
  }

  $("manualBtn").addEventListener("click", () => openSheet("config"));

  document.addEventListener("click", (event) => {
    document.querySelectorAll("details.menu-pop[open]").forEach((menu) => {
      if (!menu.contains(event.target)) menu.open = false;
    });
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      document.querySelectorAll("details.menu-pop[open]").forEach((menu) => { menu.open = false; });
    }
  });

  $("wireAll").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    btn.textContent = "Configuring…";
    try {
      const res = await api("/api/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const results = res.results || [];
      for (const result of results) if (!result.failed) {
        const agent = state.agents?.find(a => a.name === result.name);
        if (agent) agent.status = "configured";
      }
      const failed = results.filter((r) => r.failed).length;
      renderAgents();
      toast(failed ? failed + " harness(es) failed" : "Configurations saved. Reconnect or restart your agents.");
    } catch (err) {
      toast(err.message);
    }
    btn.disabled = false;
    btn.textContent = "Configure all";
  });

  $("scanBtn").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    const out = $("scanResult");
    const badge = $("scanBadge");
    btn.disabled = true;
    btn.textContent = "Scanning…";
    out.hidden = false;
    out.textContent = "Scanning local files…";
    badge.hidden = true;
    try {
      const res = await api("/api/doctor", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ history: $("history").checked }),
      });
      out.textContent = res.output || "(no output)";
      badge.hidden = false;
      badge.textContent = res.exit === 0 ? "clean" : res.exit === 1 ? "findings" : "scan incomplete";
      badge.className = "badge " + (res.exit === 0 ? "ok" : "err");
      toast(res.exit === 0 ? "Scan complete — no known values found" : res.exit === 1 ? "Scan complete — findings to review" : "Scan could not finish");
    } catch (err) {
      out.textContent = err.message;
    }
    btn.disabled = false;
    btn.textContent = "Run scan";
  });

  function renderAudit() {
    const list = $("auditList");
    const entries = state.data?.audit || [];
    list.textContent = "";
    $("auditEmpty").hidden = entries.length > 0;
    list.hidden = entries.length === 0;

    if (entries.length) {
      list.append(el("div", { class: "audit-head" }, [
        el("span", { text: "Time" }),
        el("span", { text: "Action" }),
        el("span", { text: "Secrets" }),
        el("span", { text: "Command" }),
      ]));
    }

    for (const entry of entries) {
      const secretNames = (entry.secrets || []).join(", ");
      list.append(el("div", { class: "audit-row" }, [
        el("time", { class: "audit-time", text: entry.ts ? new Intl.DateTimeFormat(undefined, {month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"}).format(new Date(entry.ts)) : "", datetime: entry.ts }),
        el("span", { class: "audit-action", text: entry.action || "inject" }),
        el("span", { class: "audit-secrets", text: secretNames || "—", title: secretNames }),
        el("span", {
          class: "audit-cmd",
          text: entry.cmd || "",
          title: entry.cmd || "",
        }),
      ]));
    }
  }

  function setFormMode(mode) {
    state.formMode = mode;
    document.querySelectorAll("#modeSeg .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === mode);
      btn.setAttribute("aria-pressed", String(btn.dataset.mode === mode));
    });
    $("valueWrap").hidden = mode !== "value";
    $("genWrap").hidden = mode !== "generate";
  }

  function setScope(scope) {
    state.scope = scope;
    $("fScope").value = scope;
  }

  function renderNameMeta() {
    const name = $("fName").value.trim();
    const hint = $("nameHint");
    if (!name) {
      hint.textContent = "Uppercase environment variable name — letters, digits, underscore.";
      hint.classList.remove("ok");
    } else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      hint.textContent = "Referenced as sm://" + name;
      hint.classList.add("ok");
    } else {
      hint.textContent = "Use letters, digits and underscore, starting with a letter or underscore.";
      hint.classList.remove("ok");
    }
  }

  function attachGroupCombo(input, menu, opts = {}) {
    let items = [];
    let active = -1;
    const combo = input.closest(".combo");
    const groups = () => Array.from(new Set((state.data?.secrets || []).map((s) => s.service).filter(Boolean))).sort();

    function close() {
      menu.hidden = true;
      input.setAttribute("aria-expanded", "false");
      input.removeAttribute("aria-activedescendant");
      combo.classList.remove("open");
      active = -1;
    }

    function choose(index) {
      const item = items[index];
      if (!item) return;
      input.value = item.value;
      close();
    }

    function render(useFilter = true) {
      const typed = input.value.trim();
      const q = useFilter ? typed.toLowerCase() : "";
      const existing = groups();
      const noneLabel = opts.noneLabel || "No group";
      items = [];
      menu.textContent = "";
      if (opts.allowNone && (!q || noneLabel.toLowerCase().includes(q))) items.push({ value: "", label: noneLabel });
      for (const group of existing) {
        if (!q || group.toLowerCase().includes(q)) items.push({ value: group, label: group });
      }
      if (useFilter && typed && !existing.some((g) => g.toLowerCase() === q)) {
        items.push({ value: typed, label: "Create “" + typed + "”", create: true });
      }
      items.forEach((item, index) => {
        const row = el("button", {
          class: "combo-item" + (item.create ? " create" : ""),
          type: "button",
          role: "option",
          id: menu.id + "-" + index,
          "aria-selected": String(input.value === item.value),
          text: item.label,
        });
        row.addEventListener("mousedown", (event) => { event.preventDefault(); choose(index); });
        menu.append(row);
      });
      menu.hidden = items.length === 0;
      input.setAttribute("aria-expanded", String(!menu.hidden));
      combo.classList.toggle("open", !menu.hidden);
    }

    input.addEventListener("focus", () => render(false));
    input.addEventListener("input", () => render(true));
    input.addEventListener("click", () => { if (menu.hidden) render(false); });
    input.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !menu.hidden) {
        event.preventDefault();
        event.stopPropagation();
        close();
        return;
      }
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        if (menu.hidden) render(false);
        const rows = Array.from(menu.querySelectorAll(".combo-item"));
        if (!rows.length) return;
        event.preventDefault();
        active = (active + (event.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length;
        rows.forEach((row, index) => row.classList.toggle("active", index === active));
        input.setAttribute("aria-activedescendant", rows[active].id);
      } else if (event.key === "Enter" && !menu.hidden && active >= 0) {
        event.preventDefault();
        choose(active);
      }
    });
    input.addEventListener("blur", () => setTimeout(close, 120));
    document.addEventListener("click", (event) => {
      if (!combo.contains(event.target)) close();
    });
  }

  function setupFilePicker(input, button, nameEl, clear, drop) {
    const describe = () => {
      const file = input.files[0];
      if (!file) {
        nameEl.textContent = "No file selected";
        clear.hidden = true;
        return;
      }
      const size = file.size < 1024 ? file.size + " B"
        : file.size < 1048576 ? Math.round(file.size / 1024) + " KB"
        : (file.size / 1048576).toFixed(1) + " MB";
      nameEl.textContent = file.name + " · " + size;
      clear.hidden = false;
    };
    describe();
    button.addEventListener("click", () => input.click());
    input.addEventListener("change", describe);
    clear.addEventListener("click", () => {
      input.value = "";
      input.dispatchEvent(new Event("change"));
      describe();
    });
    drop.addEventListener("dragover", (event) => { event.preventDefault(); drop.classList.add("dragover"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("dragover"));
    drop.addEventListener("drop", (event) => {
      event.preventDefault();
      drop.classList.remove("dragover");
      if (event.dataTransfer && event.dataTransfer.files.length) {
        input.files = event.dataTransfer.files;
        input.dispatchEvent(new Event("change"));
      }
    });
  }

  function openAddSheet(group = "") {
    openSheet("add");
    if (group) $("fGroupAdd").value = group;
  }

  function maskValue(value) {
    if (!value) return "";
    if (value.length <= 8) return "••••••••";
    return value.slice(0, 4) + "…" + value.slice(-4);
  }

  let detectVersion = 0;
  let reviewVersion = 0;
  let reviewTimer;
  let reviewedSelection = "";

  function importEntries() {
    return Array.from($("detectResults").querySelectorAll(".review-entry"))
      .filter(row => row.querySelector(".review-select").checked)
      .map(row => ({
        id: row.dataset.id,
        name: row.querySelector(".review-name").value.trim(),
        value: row.querySelector(".review-value").value,
        service: row.querySelector(".review-service").value.trim(),
        sensitive: row.querySelector(".review-kind").value === "secret",
      }));
  }

  function resetReview() {
    detectVersion++;
    reviewVersion++;
    clearTimeout(reviewTimer);
    reviewedSelection = "";
    $("detectResults").textContent = "";
    $("detectWarnings").textContent = "";
    $("reviewStatus").hidden = true;
    $("saveBtn").disabled = true;
  }

  function renderDetections(suggestions, warnings = []) {
    const list = $("detectResults");
    list.textContent = "";
    $("detectWarnings").textContent = "";
    for (const warning of warnings) {
      $("detectWarnings").append(el("p", {class: "review-warning", text: "Line " + warning.line + ": " + warning.message}));
    }
    if (!suggestions.length) {
      list.append(el("p", {
        class: "hint detect-empty",
        text: "No values recognized. Try labeled text (email: you@example.org), JSON, YAML, or KEY=value. The text was not executed.",
      }));
      $("saveBtn").disabled = true;
      return;
    }
    const toolbar = el("div", {class: "review-toolbar"});
    for (const [label, select] of [["Select new", true], ["Select none", false]]) {
      toolbar.append(el("button", {type: "button", class: "btn small ghost", text: label, onclick: () => {
        list.querySelectorAll(".review-entry").forEach(row => { row.querySelector(".review-select").checked = select && row.dataset.conflict === "new"; });
        updateDetectSave();
      }}));
    }
    list.append(toolbar);
    for (const suggestion of suggestions) {
      const row = el("section", {class: "review-entry", "data-id": suggestion.id, "data-conflict": suggestion.conflict});
      const selected = el("input", {type: "checkbox", class: "review-select", "aria-label": "Import " + suggestion.name});
      selected.checked = suggestion.conflict === "new";
      const origin = suggestion.source + (suggestion.line ? " · line " + suggestion.line : "");
      const status = el("span", {class: "review-conflict"});
      row.append(el("div", {class: "review-entry-head"}, [selected, el("p", {class: "hint", text: origin}), status]));
      const field = (label, input, className = "") => el("label", {class: "field " + className}, [document.createTextNode(label), input]);
      const name = el("input", {class: "review-name", value: suggestion.name, autocomplete: "off", spellcheck: "false"});
      const service = el("input", {class: "review-service", value: suggestion.service || "", placeholder: "No group", autocomplete: "off", spellcheck: "false"});
      const value = el("input", {class: "review-value", value: suggestion.value, type: suggestion.sensitive ? "password" : "text", autocomplete: "new-password", spellcheck: "false"});
      const reveal = el("button", {type: "button", class: "btn small ghost", text: "Show", "aria-label": "Show pasted value for " + suggestion.name, "aria-pressed": "false"});
      reveal.addEventListener("click", () => {
        const show = value.type === "password";
        value.type = show ? "text" : "password";
        reveal.textContent = show ? "Hide" : "Show";
        reveal.setAttribute("aria-pressed", String(show));
      });
      const kind = el("select", {class: "review-kind"}, [el("option", {value: "secret", text: "Secret — redact output"}), el("option", {value: "config", text: "Config — visible in output"})]);
      kind.value = suggestion.sensitive ? "secret" : "config";
      const valueField = field("Pasted value", value, "review-value-field");
      valueField.append(reveal);
      row.append(el("div", {class: "review-fields"}, [field("Name", name), field("Group (existing or new)", service), valueField, field("Type", kind)]));
      row.append(el("p", {class: "hint", text: suggestion.reason}));
      status.dataset.status = suggestion.conflict;
      status.textContent = conflictText(suggestion.conflict);
      kind.addEventListener("change", () => { value.type = kind.value === "secret" ? "password" : "text"; reveal.textContent = value.type === "password" ? "Show" : "Hide"; });
      row.addEventListener("input", event => { if (event.target !== selected) selected.checked = true; updateDetectSave(); });
      list.append(row);
    }
    updateDetectSave();
  }

  function conflictText(status) {
    return ({new: "New entry", same: "Already saved · unchanged", different: "Different value · rename to keep both", unavailable: "Stored value unavailable"})[status] || "Checking…";
  }

  function updateDetectSave() {
    const entries = importEntries();
    if (entries.length && reviewedSelection === JSON.stringify(entries)) {
      $("saveBtn").disabled = state.busy;
      return;
    }
    const version = ++reviewVersion;
    clearTimeout(reviewTimer);
    reviewedSelection = "";
    $("saveBtn").disabled = true;
    $("reviewStatus").hidden = false;
    if (!entries.length) { $("reviewStatus").textContent = "Select entries to import. Existing entries stay untouched."; return; }
    $("reviewStatus").textContent = "Checking selected entries against your local vault…";
    reviewTimer = setTimeout(async () => {
      try {
        const result = await api("/api/review-detected", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({text: $("pasteData").value, entries, scope: "global"})});
        if (version !== reviewVersion || state.sheet?.mode !== "import") return;
        let blocked = false;
        for (let i = 0; i < result.entries.length; i++) {
          const item = result.entries[i];
          const row = $("detectResults").querySelector('[data-id="' + entries[i].id + '"]');
          row.dataset.conflict = item.conflict;
          const status = row.querySelector(".review-conflict");
          status.dataset.status = item.conflict;
          status.textContent = conflictText(item.conflict);
          blocked ||= item.conflict === "different" || item.conflict === "unavailable";
        }
        $("reviewStatus").textContent = blocked ? "Resolve the highlighted conflicts or uncheck those entries. No stored value will be replaced." : entries.length + " selected. Existing equal values and their metadata will stay unchanged.";
        if (!blocked) reviewedSelection = JSON.stringify(entries);
        $("saveBtn").disabled = blocked || state.busy;
      } catch (err) {
        if (version === reviewVersion) $("reviewStatus").textContent = err.message;
      }
    }, 180);
  }

  function setKind(kind) {
    state.kind = kind;
    document.querySelectorAll("#kindSeg .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.kind === kind);
      btn.setAttribute("aria-pressed", String(btn.dataset.kind === kind));
    });
    $("kindHint").textContent = kind === "config"
      ? "Injected but never masked — for base URLs and model names."
      : "Stored as a credential — masked in captured output.";
    if (state.sheet?.mode === "add") $("saveBtn").textContent = kind === "config" ? "Store config" : "Store secret";
  }

  async function loadConfigSnippets() {
    const list = $("configList");
    list.textContent = "Loading…";
    try {
      const data = await api("/api/mcp-config");
      list.textContent = "";
      list.classList.remove("muted");
      for (const snippet of data.snippets) {
        const block = el("div", { class: "config-block" });
        block.append(el("h3", { text: snippet.agents.join(", ") }));
        for (const file of snippet.files) block.append(el("p", { class: "config-files", text: file }));
        const pre = el("pre", { class: "config-code" });
        pre.append(el("code", { text: snippet.body }));
        block.append(pre);
        const copy = el("button", { class: "btn small", type: "button", text: "Copy " + snippet.lang.toUpperCase() });
        copy.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(snippet.body);
            toast("Copied");
          } catch (err) {
            const ta = document.createElement("textarea");
            ta.value = snippet.body;
            document.body.append(ta);
            ta.select();
            document.execCommand("copy");
            ta.remove();
            toast("Copied");
          }
        });
        block.append(copy);
        list.append(block);
      }
      if (state.sheet?.mode === "config") $("sheetBody").scrollTop = 0;
    } catch (err) {
      list.textContent = "Could not load snippets: " + err.message;
    }
  }

  function openSheet(mode, secret) {
    if (mode !== "config" && (!state.data?.initialized || state.data.vaultError)) { toast("Create or unlock the vault first."); return; }
    if (state.busy) return;
    state.opener = document.activeElement;
    state.sheet = { mode, name: secret?.name || null, scope: secret?.scope || null, originalService: secret?.service || "" };
    const sheet = state.sheet;
    $("sheet").dataset.mode = mode;
    const bulk = mode === "import";
    const config = mode === "config";
    const group = mode === "group" || mode === "service";
    $("bulkFields").hidden = !bulk;
    $("configFields").hidden = !config;
    $("modeSeg").parentElement.hidden = bulk || config || group;
    $("sheetTitle").textContent = bulk ? "Import secrets" : config ? "Manual setup" : group ? "Move to group" : mode === "add" ? "Add secret" : "Replace stored value";
    if (mode === "service") $("sheetTitle").textContent = "Manage group";
    $("sheetSub").textContent = mode === "add"
      ? "Stored once in the vault. Agents receive it at runtime — never in their context."
      : bulk ? "Paste anything — .env lines, setup commands, or a mix. Review before storing."
      : config ? "Paste a snippet into any MCP client. Detected harnesses can also be wired from Configure all."
      : group ? "Choose a group or type a new one. Leave empty to ungroup."
      : "This replaces the local value. Create and revoke keys with your provider separately.";
    $("nameRow").hidden = mode !== "add";
    $("rotateRow").hidden = mode !== "rotate" && !group;
    $("rotateName").textContent = secret?.name || "";
    $("groupWrap").hidden = !group;
    $("fGroup").value = secret?.service || "";
    $("scopeRow").hidden = mode !== "add";
    $("kindRow").hidden = mode !== "add";
    $("addGroupRow").hidden = mode !== "add";
    $("fName").value = "";
    $("fValue").value = "";
    $("fValue").type = "password";
    $("revealValue").setAttribute("aria-label", "Show value");
    $("revealValue").setAttribute("aria-pressed", "false");
    renderNameMeta();
    $("fGroupAdd").value = "";
    $("fGenerateProfile").value = "hex";
    $("fGenerateLength").value = "32";
    $("formError").hidden = true;
    $("saveBtn").textContent = bulk ? "Store selected" : group ? "Save" : mode === "add" ? "Store secret" : "Replace value";
    $("saveBtn").disabled = bulk;
    $("saveBtn").hidden = config;
    $("cancelBtn").textContent = config ? "Close" : "Cancel";
    setFormMode("value");
    setKind("secret");
    if (bulk || config || group) $("valueWrap").hidden = true;
    setScope("global");
    $("pasteData").value = "";
    $("pasteFile").value = "";
    $("pasteFile").dispatchEvent(new Event("change"));
    resetReview();
    if (!bulk) $("saveBtn").disabled = false;
    $("discardBtn").hidden = true;
    document.querySelector(".app").inert = true;

    $("sheetBody").scrollTop = 0;
    $("scrim").hidden = false;
    $("sheet").hidden = false;
    requestAnimationFrame(() => {
      $("scrim").classList.add("open");
      $("sheet").classList.add("open");
    });
    if (config) loadConfigSnippets();
    setTimeout(() => {
      if (state.sheet !== sheet) return;
      if (config) $("sheetClose").focus();
      else if (group) $("fGroup").focus();
      else (bulk ? $("pasteData") : mode === "add" ? $("fName") : $("fValue")).focus();
    }, 60);
  }

  function closeSheet(force = false) {
    if (state.busy) return;
    if (!force && ($("fValue").value || $("fName").value || $("pasteData").value)) {
      $("formError").textContent = "You have unsaved changes. Save them or choose Discard changes.";
      $("formError").hidden = false;
      $("discardBtn").hidden = false;
      $("discardBtn").focus();
      return;
    }
    state.sheet = null;
    $("fValue").value = $("fName").value = $("pasteData").value = $("pasteFile").value = $("fGroup").value = "";
    $("pasteFile").dispatchEvent(new Event("change"));
    resetReview();
    document.querySelector(".app").inert = false;
    state.opener?.focus();
    $("scrim").classList.remove("open");
    $("sheet").classList.remove("open");
    setTimeout(() => {
      if (!state.sheet) { $("scrim").hidden = true; $("sheet").hidden = true; }
    }, 200);
  }

  $("secretForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!state.sheet) return;
    const error = $("formError");
    error.hidden = true;

    if (state.sheet.mode === "import") {
      const entries = importEntries();
      if (!entries.length) {
        error.textContent = "Detect the text and select at least one entry.";
        error.hidden = false;
        return;
      }
      if (reviewedSelection !== JSON.stringify(entries)) { updateDetectSave(); return; }
      state.busy = true;
      $("saveBtn").disabled = true;
      $("saveBtn").textContent = "Storing…";
      try {
        const result = await api("/api/add-detected", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: $("pasteData").value, entries, scope: "global" }),
        });
        state.busy = false;
        closeSheet(true);
        toast(result.count + " entries processed; existing values kept");
        await loadState();
      } catch (err) {
        state.busy = false;
        error.textContent = err.message;
        error.hidden = false;
        $("saveBtn").disabled = false;
        $("saveBtn").textContent = "Store selected";
      }
      return;
    }

    if (state.sheet.mode === "group" || state.sheet.mode === "service") {
      const service = $("fGroup").value.trim();
      if (service && !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(service)) {
        error.textContent = "Group names use letters, digits, dot, dash, underscore (max 32).";
        error.hidden = false;
        $("fGroup").focus();
        return;
      }
      state.busy = true; $("saveBtn").disabled = true; $("saveBtn").textContent = "Saving…";
      try {
        const change = {from: state.sheet.originalService, to: service, scope: state.sheet.scope, names: state.sheet.members};
        const entireGroup = state.sheet.mode === "service";
        if (entireGroup) {
          const result = await api("/api/service", {method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(change)});
          change.names = result.names;
        } else await api("/api/group", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({name: state.sheet.name, scope: state.sheet.scope, service})});
        state.busy = false; closeSheet(true);
        toast(service ? "Moved to " + service : "Ungrouped", entireGroup ? async () => {
          await api("/api/service", {method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({...change, from: change.to, to: change.from})});
          await loadState();
        } : null);
        await loadState();
      } catch (err) { state.busy = false; error.textContent = err.message; error.hidden = false; $("saveBtn").disabled = false; $("saveBtn").textContent = "Save"; }
      return;
    }

    const value = state.formMode === "value" ? $("fValue").value : "";
    const generate = state.formMode === "generate"
      ? $("fGenerateProfile").value + "/" + $("fGenerateLength").value.trim()
      : "";
    if (state.formMode === "generate") {
      const n = Number($("fGenerateLength").value);
      if (!Number.isInteger(n) || n < 8 || n > 256) {
        error.textContent = "Length must be a whole number between 8 and 256.";
        error.hidden = false;
        $("fGenerateLength").focus();
        return;
      }
    }
    if (!value && !generate) {
      error.textContent = "Enter a value or generate one.";
      error.hidden = false;
      $("fValue").focus();
      return;
    }

    const body = { value, generate };
    if (state.sheet.mode === "add") {
      const name = $("fName").value.trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
        error.textContent = "Use letters, digits and underscore, starting with a letter or underscore.";
        error.hidden = false;
        $("fName").focus();
        return;
      }
      body.name = name;
      body.scope = state.scope;
      const group = $("fGroupAdd").value.trim();
      if (group && !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(group)) {
        error.textContent = "Group names use letters, digits, dot, dash, underscore (max 32).";
        error.hidden = false;
        $("fGroupAdd").focus();
        return;
      }
      body.service = group;
      body.sensitive = state.kind !== "config";
    } else {
      body.name = state.sheet.name;
    }

    const mode = state.sheet.mode;
    const kind = state.kind;
    state.busy = true;
    const btn = $("saveBtn");
    btn.disabled = true;
    btn.textContent = "Saving…";
    try {
      await api(mode === "add" ? "/api/add" : "/api/rotate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      state.busy = false;
      closeSheet(true);
      toast(mode === "add" ? (kind === "config" ? "Config stored" : "Secret stored") : "Secret rotated");
      await loadState();
    } catch (err) {
      state.busy = false;
      error.textContent = err.message;
      error.hidden = false;
      btn.disabled = false;
      btn.textContent = mode === "add" ? "Store secret" : "Rotate";
    }
  });

  $("pasteData").addEventListener("input", () => {
    resetReview();
  });
  $("pasteFile").addEventListener("change", async (event) => {
    const file = event.target.files[0];
    if (!file) { resetReview(); return; }
    if (file.size > 128 * 1024) { toast("Choose a file smaller than 128 KiB."); return; }
    $("pasteData").value = await file.text();
    resetReview();
  });
  $("detectResults").addEventListener("change", updateDetectSave);
  $("detectBtn").addEventListener("click", async (event) => {
    const text = $("pasteData").value;
    if (!text.trim()) { toast("Paste some text first."); return; }
    const btn = event.currentTarget;
    const version = ++detectVersion;
    const sheet = state.sheet;
    btn.disabled = true;
    btn.textContent = "Detecting…";
    $("formError").hidden = true;
    try {
      const result = await api("/api/detect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (version === detectVersion && state.sheet === sheet && $("pasteData").value === text) renderDetections(result.suggestions || [], result.warnings || []);
    } catch (err) {
      if (version === detectVersion && state.sheet === sheet) {
        $("formError").textContent = err.message;
        $("formError").hidden = false;
        $("saveBtn").disabled = true;
      }
    }
    btn.disabled = false;
    btn.textContent = "Detect";
  });

  $("backupForm").addEventListener("submit", async event => {
    event.preventDefault();
    const password = $("backupPassword").value;
    if (password.length < 12 || password !== $("backupConfirm").value) {
      $("backupStatus").textContent = "Use at least 12 characters and enter the same passphrase twice.";
      return;
    }
    const button = $("backupBtn");
    button.disabled = true;
    $("backupStatus").textContent = "Encrypting on this device…";
    try {
      const res = await authFetch("/api/recovery/export", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({passphrase: password})});
      if (!res.ok) throw new Error((await res.json()).error || "Could not create archive.");
      const data = await res.blob();
      const url = URL.createObjectURL(data);
      const link = el("a", {href: url, download: "sm-recovery.age"});
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      $("backupPassword").value = $("backupConfirm").value = "";
      $("backupStatus").textContent = "Encrypted archive ready to save. Verify the saved file below; keep its passphrase separately.";
      await loadState();
    } catch (err) { $("backupStatus").textContent = err.message; }
    finally { button.disabled = false; }
  });

  let verifiedArchive = null;
  let recoveryVersion = 0;
  $("restoreFile").addEventListener("change", () => {
    verifiedArchive = null;
    recoveryVersion++;
    $("restoreBtn").hidden = true;
    $("restoreStatus").textContent = "";
  });
  $("restorePassword").addEventListener("input", () => {
    verifiedArchive = null;
    recoveryVersion++;
    $("restoreBtn").hidden = true;
    $("restoreStatus").textContent = "";
  });

  async function recoveryRequestBody(confirm = false) {
    const file = $("restoreFile").files[0];
    const passphrase = $("restorePassword").value;
    if (!file || file.size > 32 * 1024 * 1024) throw new Error("Choose an encrypted archive up to 32 MiB.");
    const data = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(",")[1]);
      reader.onerror = () => reject(new Error("Could not read the archive."));
      reader.readAsDataURL(file);
    });
    return {data, passphrase, confirm};
  }

  $("restoreForm").addEventListener("submit", async event => {
    event.preventDefault();
    const version = ++recoveryVersion;
    verifiedArchive = null;
    $("restoreBtn").hidden = true;
    $("verifyBackupBtn").disabled = true;
    $("restoreStatus").textContent = "Decrypting and verifying on this device…";
    try {
      const body = await recoveryRequestBody();
      const result = await api("/api/recovery/inspect", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
      if (version !== recoveryVersion) return;
      $("restoreStatus").textContent = "Verified: " + result.summary.entries + " global entries, " + result.summary.storedValues + " stored values. " + (result.canRestore ? "Ready to restore into this empty vault. Project manifests are restored separately." : "This vault already exists; verification changed nothing. Restore on an empty destination instead.");
      verifiedArchive = result.canRestore ? {file: $("restoreFile").files[0], version} : null;
      $("restoreBtn").hidden = !result.canRestore;
      if (!result.canRestore) $("restorePassword").value = "";
    } catch (err) { if (version === recoveryVersion) $("restoreStatus").textContent = err.message; }
    finally { $("verifyBackupBtn").disabled = false; }
  });

  $("restoreBtn").addEventListener("click", async () => {
    if (!verifiedArchive || verifiedArchive.version !== recoveryVersion) return;
    const version = recoveryVersion;
    $("restoreBtn").disabled = true;
    $("restoreFile").disabled = $("restorePassword").disabled = $("verifyBackupBtn").disabled = true;
    $("restoreStatus").textContent = "Restoring encrypted values to the local vault…";
    try {
      const body = await recoveryRequestBody(true);
      if (version !== recoveryVersion) return;
      const result = await api("/api/recovery/restore", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
      const message = result.warning || "Restore complete. Values are encrypted with this device's identity. Restore project manifests from their repositories separately.";
      $("restorePassword").value = $("restoreFile").value = "";
      $("restoreFile").dispatchEvent(new Event("change"));
      verifiedArchive = null;
      $("restoreBtn").hidden = true;
      $("restoreStatus").textContent = message;
      await loadState();
    } catch (err) { $("restoreStatus").textContent = err.message; }
    finally { $("restoreBtn").disabled = false; $("restoreFile").disabled = $("restorePassword").disabled = $("verifyBackupBtn").disabled = false; }
  });
  $("initializeBtn").addEventListener("click", async event => {
    const btn = event.currentTarget; btn.disabled = true; btn.textContent = "Creating vault…";
    try { await api("/api/initialize",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}); await loadState(); toast("Vault ready. Add your first credentials."); }
    catch (err) { $("loadError").textContent = err.message; $("loadError").hidden = false; }
    finally { btn.disabled = false; btn.textContent = "Create vault"; }
  });

  document.querySelectorAll("#modeSeg .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => setFormMode(btn.dataset.mode));
  });
  $("fScope").addEventListener("change", () => setScope($("fScope").value));
  $("fName").addEventListener("input", renderNameMeta);
  $("revealValue").addEventListener("click", () => {
    const input = $("fValue");
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    $("revealValue").setAttribute("aria-label", show ? "Hide value" : "Show value");
    $("revealValue").setAttribute("aria-pressed", String(show));
  });
  document.querySelectorAll("#kindSeg .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => setKind(btn.dataset.kind));
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => setView(btn.dataset.view));
  });

  setupFilePicker($("pasteFile"), $("pasteFileBtn"), $("pasteFileName"), $("pasteFileClear"), $("pasteDrop"));
  setupFilePicker($("restoreFile"), $("restoreFileBtn"), $("restoreFileName"), $("restoreFileClear"), $("restoreDrop"));
  $("addBtn").addEventListener("click", () => openAddSheet());
  $("importBtn").addEventListener("click", () => openSheet("import"));
  $("emptyAdd").addEventListener("click", () => openAddSheet());
  attachGroupCombo($("fGroup"), $("groupMenu"), { allowNone: true, noneLabel: "Ungroup" });
  attachGroupCombo($("fGroupAdd"), $("groupMenuAdd"), { allowNone: true, noneLabel: "No group" });
  $("emptyClear").addEventListener("click", () => {
    state.filter = "";
    $("filter").value = "";
    renderSecrets();
    $("filter").focus();
  });
  $("checkUpdates").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    try {
      const result = await api("/api/update/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (state.data) state.data.update = result;
      renderUpdate(result);
      toast(result.available ? "Update available: v" + result.latest : "You're up to date (v" + result.current + ")");
    } catch (err) {
      toast(err.message);
    }
    btn.disabled = false;
  });

  $("updateDismiss").addEventListener("click", () => { $("updateBanner").hidden = true; });

  $("refresh").addEventListener("click", () => {
    loadState();
    if (state.view === "agents") loadAgents(true);
  });
  $("filter").addEventListener("input", (event) => {
    state.filter = event.target.value;
    renderSecrets();
  });
  $("scrim").addEventListener("click", () => closeSheet());
  $("sheetClose").addEventListener("click", () => closeSheet());
  $("cancelBtn").addEventListener("click", () => closeSheet());
  $("discardBtn").addEventListener("click", () => closeSheet(true));

  $("sheet").addEventListener("keydown", (event) => {
    if (event.key !== "Tab") return;
    const focusable = Array.from(
      $("sheet").querySelectorAll("button, input, select, textarea")
    ).filter((node) => !node.disabled && node.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  document.addEventListener("keydown", (event) => {
    const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);
    if (event.key === "Escape" && state.sheet) {
      closeSheet();
      return;
    }
    if (typing || state.sheet || document.querySelector("dialog[open]")) return;
    if (event.key === "/") {
      event.preventDefault();
      setView("secrets");
      $("filter").focus();
    } else if (event.key.toLowerCase() === "n") {
      event.preventDefault();
      openSheet("add");
    }
  });

  window.addEventListener("beforeunload", event => {
    if (state.sheet && ($("fValue").value || $("pasteData").value)) { event.preventDefault(); event.returnValue = ""; }
  });
  window.addEventListener("hashchange", () => setView(location.hash.slice(1)));
  setView(location.hash.slice(1));
  loadState();
})();
