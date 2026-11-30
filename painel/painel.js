const byId = (id) => document.getElementById(id);
const types = {
  permitido: { label: "Permitido", card: "Tráfego permitido", icon: "✓", source: "trafego", page: "trafego" },
  bloqueado: { label: "Bloqueado", card: "Tráfego bloqueado", icon: "×", source: "trafego", page: "trafego" },
  suricata: { label: "Suricata", card: "Alertas Suricata", icon: "◇", source: "suricata", page: "alertas" },
  ia: { label: "IA", card: "Anomalias da IA", icon: "◈", source: "ia", page: "alertas" },
  tls: { label: "TLS", page: "sites" },
  http: { label: "HTTP", page: "sites" },
  dns: { label: "DNS", page: "sites" },
};
const overviewTypes = ["permitido", "bloqueado", "suricata", "ia"];
const pages = {
  visao: ["Visão geral", "Acompanhe tráfego, alertas e alterações do gateway."],
  trafego: ["Tráfego", "Consulte os eventos de encaminhamento registrados pelo nftables."],
  sites: ["Sites", "Veja domínios observados em conexões web e consultas DNS."],
  alertas: ["Alertas", "Investigue os registros do Suricata e do detector de anomalias."],
  politicas: ["Políticas", "Consulte as revisões e compare o conteúdo dos arquivos de regras."],
};
const charts = {
  trafego: { title: "Tráfego do gateway", description: "Eventos registrados pelo nftables", unit: "Eventos amostrados",
    colors: { permitido: "#5cdec0", bloqueado: "#ff927f" } },
  sites: { title: "Atividade de sites", description: "Domínios observados em TLS, HTTP e DNS", unit: "Observações por intervalo",
    colors: { tls: "#70bbed", http: "#5cdec0", dns: "#b5a7fb" } },
  alertas: { title: "Alertas ao longo do tempo", description: "Ocorrências do Suricata e da IA", unit: "Alertas por intervalo",
    colors: { suricata: "#f4ba73", ia: "#b5a7fb" } },
};
const dateTime = new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "medium" });
const clock = new Intl.DateTimeFormat("pt-BR", { hour: "2-digit", minute: "2-digit" });
const updateClock = new Intl.DateTimeFormat("pt-BR", { timeStyle: "medium" });
const day = new Intl.DateTimeFormat("pt-BR", { day: "2-digit", month: "2-digit" });
const number = new Intl.NumberFormat("pt-BR");
const state = { snapshot: null, page: "visao", type: "todos", period: "24h", offset: 0, selected: null, perPage: 25 };
const hiddenSeries = new Set();
const chart = byId("traffic-chart");
const chartTip = byId("chart-tip");
const detail = byId("detail");
let chartMode;
let loading = false;
let refreshQueued = false;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function timeValue(time) {
  return new Date(time * 1000);
}

function address(ip, port) {
  if (!ip) return "—";
  ip = String(ip);
  if (port === undefined || port === null) return ip;
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

function statusText(status, fallback) {
  return status && status.estado !== "ativo" && status.estado !== "demo" ? status.detalhe : fallback;
}

function renderMetrics() {
  const stats = state.snapshot;
  const kinds = state.page === "visao" ? overviewTypes : overviewTypes.filter((kind) => types[kind].page === state.page);
  const cards = kinds.map((kind) => {
    const type = types[kind];
    const source = stats.fontes[type.source];
    const card = element("a", `metric-card ${kind}`);
    card.href = `#${type.page}/${kind}`;
    const label = element("span", "metric-label");
    const marker = element("span", "metric-mark", type.icon);
    marker.setAttribute("aria-hidden", "true");
    label.append(marker, element("span", "", type.card));
    const value = source.estado === "pendente" ? "—" : number.format(stats.totais[kind] || 0);
    const note = statusText(source, type.source === "trafego" ? "Eventos registrados" : "No período selecionado");
    card.append(label, element("strong", "metric-value", value), element("span", "metric-note", note));
    return card;
  });
  byId("metrics").replaceChildren(...cards);
}

function renderRecentAlerts() {
  const alerts = state.snapshot.eventos.alertas.slice(0, 4);
  const items = alerts.map((event) => {
    const tag = types[event.tipo];
    const item = element("button", `alert-item ${event.tipo}`);
    item.type = "button";
    item.addEventListener("click", () => showEvent(event));
    const name = element("span");
    name.append(element("strong", "", event.titulo), element("small", "", `${tag.label} · ${event.origem || "—"}`));
    item.append(element("span", "metric-mark", tag.icon), name, element("time", "", clock.format(timeValue(event.hora))));
    return item;
  });
  if (!items.length) items.push(element("p", "empty", "Nenhum alerta no período."));
  byId("alert-list").replaceChildren(...items);
}

function renderFilters() {
  const allowed = state.page === "visao" ? overviewTypes : Object.keys(types).filter((key) => types[key].page === state.page);
  const filters = ["todos", ...allowed].map((kind) => {
    const option = element("button", "", types[kind]?.label || "Todos");
    option.type = "button";
    option.setAttribute("aria-pressed", String(kind === state.type));
    option.addEventListener("click", () => {
      state.type = kind;
      state.offset = 0;
      renderFilters();
      renderTable();
      [...byId("filters").children].find((node) => node.getAttribute("aria-pressed") === "true")?.focus();
    });
    return option;
  });
  byId("filters").replaceChildren(...filters);
}

function renderTable() {
  const body = byId("event-table");
  if (!state.snapshot) return;
  const query = byId("event-search").value.trim().toLocaleLowerCase("pt-BR");
  const groups = state.snapshot.eventos;
  const pool = state.page === "visao" ? [...groups.trafego, ...groups.alertas] : groups[state.page];
  const results = pool.filter((event) => {
    if (state.type !== "todos" && event.tipo !== state.type) return false;
    return [event.titulo, event.origem, event.destino, event.regra, event.protocolo, event.sensor, types[event.tipo].label]
      .join(" ").toLocaleLowerCase("pt-BR").includes(query);
  }).sort((first, second) => second.hora - first.hora);
  const { perPage } = state;
  state.offset = Math.min(state.offset, Math.max(0, Math.ceil(results.length / perPage) - 1));
  const start = state.offset * perPage;
  const rows = results.slice(start, start + perPage).map((event) => {
    const row = element("tr");
    const timestamp = timeValue(event.hora);
    const time = element("td", "mono muted", state.period === "7d" ? dateTime.format(timestamp) : clock.format(timestamp));
    time.title = dateTime.format(timestamp);
    const badge = element("td");
    badge.append(element("span", `event-label ${event.tipo}`, types[event.tipo].label));
    const title = element("td");
    const open = element("button", "event-link", event.titulo);
    open.type = "button";
    open.title = event.titulo;
    open.addEventListener("click", () => showEvent(event));
    title.append(open);
    row.append(time, badge, title, element("td", "mono", address(event.origem, event.porta_origem)),
      element("td", "mono", address(event.destino, event.porta_destino)),
      element("td", "mono muted", (state.page === "sites" ? event.sensor : event.protocolo) || "—"));
    return row;
  });
  if (!rows.length) {
    const row = element("tr");
    const emptyMessage = state.page === "sites" ? "Nenhum domínio observado neste período." : "Nenhum evento neste período.";
    const message = element("td", "empty", query ? "Nenhum evento encontrado para esta busca." : emptyMessage);
    message.colSpan = 6;
    row.append(message);
    rows.push(row);
  }
  body.replaceChildren(...rows);
  byId("table-status").textContent = results.length ? `${start + 1}–${Math.min(start + perPage, results.length)} de ${number.format(results.length)} eventos recentes` : "0 eventos";
  byId("prev").disabled = state.offset === 0;
  byId("next").disabled = start + perPage >= results.length;
}

function showEvent(event) {
  byId("detail-type").textContent = types[event.tipo].label;
  byId("detail-title").textContent = event.titulo;
  const fields = [
    ["Horário", dateTime.format(timeValue(event.hora))], ["Origem", address(event.origem, event.porta_origem)],
    ["Destino", event.destino && address(event.destino, event.porta_destino)], ["Protocolo", event.protocolo], ["Sensor", event.sensor],
    ["Regra", event.regra], ["Interface de entrada", event.entrada], ["Interface de saída", event.saida],
    ["Severidade", event.severidade], ["Categoria", event.categoria], ["Ação da regra", event.acao],
    ["Veredito do Suricata", event.veredito], ["Fluxo", event.fluxo],
    ["Pontuação", typeof event.pontuacao === "number" ? event.pontuacao.toFixed(4) : null],
    ["Janela", event.janela && `${event.janela} s`], ["Lote", event.lote],
  ];
  const description = element("dl", "detail-fields");
  for (const [key, value] of fields) {
    if (value !== null && value !== undefined) description.append(element("dt", "", key), element("dd", "", value));
  }
  const body = byId("detail-body");
  body.replaceChildren(description);
  if (event.metricas && typeof event.metricas === "object") {
    body.append(element("h3", "", "Métricas da janela"));
    const metrics = element("dl", "detail-fields");
    for (const [key, value] of Object.entries(event.metricas)) {
      const median = event.medianas?.[key];
      const text = `${number.format(value)}${typeof median === "number" ? ` · mediana ${number.format(median)}` : ""}`;
      metrics.append(element("dt", "", key.replaceAll("_", " ")), element("dd", "mono", text));
    }
    body.append(metrics);
  }
  detail.showModal();
}

function renderPolicies() {
  const container = byId("policy-list");
  const expanded = new Set([...container.querySelectorAll("details[open]")].map((node) => node.dataset.id));
  const rows = state.snapshot.politicas.map((policy) => {
    const entry = element("details");
    entry.dataset.id = String(policy.id);
    entry.open = expanded.has(entry.dataset.id);
    const summary = element("summary");
    const revision = policy.hash === null ? "Arquivo removido" : policy.anterior === null ? "Versão inicial" : policy.anterior ? "Revisão" : "Arquivo restaurado";
    summary.append(element("strong", "", policy.arquivo), element("small", "", revision));
    if (policy.hash) summary.append(element("span", "mono muted", policy.hash.slice(0, 12)));
    summary.append(element("time", "", dateTime.format(timeValue(policy.hora))));
    const diff = element("pre", "diff");
    for (const line of (policy.diff || "Sem diferenças nas linhas de texto.").split("\n")) {
      const tone = line.startsWith("+") ? "diff-added" : line.startsWith("-") ? "diff-removed" : "";
      diff.append(element("span", tone, `${line}\n`));
    }
    diff.title = policy.hash || policy.anterior || "";
    entry.append(summary, diff);
    return entry;
  });
  if (!rows.length) rows.push(element("p", "empty", "Nenhuma revisão registrada."));
  container.replaceChildren(...rows);
}

function selectChart(snapshot) {
  if (state.page !== "visao") return state.page;
  if (snapshot.fontes.trafego.estado !== "pendente") return "trafego";
  if (snapshot.sites_disponiveis) return "sites";
  if ([snapshot.fontes.suricata, snapshot.fontes.ia].some((source) => source.estado !== "pendente")) return "alertas";
  return "trafego";
}

function renderChart(snapshot) {
  const mode = selectChart(snapshot);
  const { title, description, colors, unit } = charts[mode];
  const legend = byId("chart-legend");
  if (chartMode !== mode) {
    chartMode = mode;
    state.selected = null;
    byId("chart-title").textContent = title;
    byId("chart-description").textContent = description;
    byId("chart-unit").textContent = unit;
    chart.setAttribute("aria-label", `${title} por intervalo`);
    legend.replaceChildren(...Object.keys(colors).map((name) => {
      const button = element("button");
      button.type = "button";
      button.dataset.series = name;
      button.setAttribute("aria-pressed", String(!hiddenSeries.has(name)));
      button.append(element("i", `key ${name}`), element("span", "", types[name].label), element("strong", "series-count"));
      button.addEventListener("click", () => {
        if (hiddenSeries.has(name)) hiddenSeries.delete(name);
        else hiddenSeries.add(name);
        button.setAttribute("aria-pressed", String(!hiddenSeries.has(name)));
        drawChart();
      });
      return button;
    }));
  }
  byId("chart-source").textContent = {
    trafego: snapshot.fontes.trafego.detalhe,
    sites: snapshot.fonte_sites,
    alertas: ["suricata", "ia"].some((key) => snapshot.fontes[key].estado !== "pendente") ? "Fontes de alerta" : "Aguardando registros de alerta",
  }[mode];
  for (const button of legend.children) {
    const total = snapshot.serie.reduce((sum, sample) => sum + (sample[button.dataset.series] || 0), 0);
    button.querySelector(".series-count").textContent = number.format(total);
  }
  drawChart();
}

function drawChart() {
  const series = state.snapshot?.serie;
  if (!series || !chartMode || chart.clientWidth === 0) return;
  const colors = charts[chartMode].colors;
  const visible = Object.keys(colors).filter((name) => !hiddenSeries.has(name));
  const width = chart.clientWidth;
  const height = chart.clientHeight;
  const pixelRatio = window.devicePixelRatio || 1;
  const pixelWidth = Math.round(width * pixelRatio);
  const pixelHeight = Math.round(height * pixelRatio);
  if (chart.width !== pixelWidth || chart.height !== pixelHeight) {
    chart.width = pixelWidth;
    chart.height = pixelHeight;
  }
  const ctx = chart.getContext("2d");
  if (!ctx) return;
  ctx.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const left = 37, right = width - 14, top = 10, bottom = height - 26;
  const max = Math.max(4, ...series.flatMap((sample) => visible.map((key) => sample[key] || 0)));
  const magnitude = 10 ** Math.floor(Math.log10(max / 4));
  const step = Math.ceil(max / (4 * magnitude)) * magnitude;
  const x = (i) => left + (right - left) * i / (series.length - 1);
  const y = (value) => bottom - (bottom - top) * value / (4 * step);
  ctx.font = "11px ui-monospace, monospace";
  ctx.fillStyle = "#93a3bd";
  ctx.strokeStyle = "#28364b";
  ctx.textAlign = "right";
  for (let tick = 0; tick <= 4; tick++) {
    const yy = y(tick * step);
    ctx.beginPath();
    ctx.moveTo(left, yy);
    ctx.lineTo(right, yy);
    ctx.stroke();
    ctx.fillText(number.format(Math.round(tick * step)), left - 8, yy + 4);
  }
  for (let i = 0; i < series.length; i += width > 500 ? 3 : 5) {
    const timestamp = timeValue(series[i].hora);
    ctx.textAlign = i === 0 ? "left" : "center";
    const formatter = state.period === "7d" ? day : state.period === "5m" ? updateClock : clock;
    ctx.fillText(formatter.format(timestamp), x(i), height - 7);
  }

  for (const key of visible) {
    const line = colors[key];
    const path = new Path2D();
    const points = series.map((sample, i) => [x(i), y(sample[key] || 0)]);
    path.moveTo(...points[0]);
    for (let i = 1; i < points.length; i++) {
      const [previousX, previousY] = points[i - 1];
      const [xx, yy] = points[i];
      const middle = (previousX + xx) / 2;
      path.bezierCurveTo(middle, previousY, middle, yy, xx, yy);
    }
    const area = new Path2D(path);
    area.lineTo(right, bottom);
    area.lineTo(left, bottom);
    area.closePath();
    const gradient = ctx.createLinearGradient(0, top, 0, bottom);
    gradient.addColorStop(0, `${line}32`);
    gradient.addColorStop(1, "#151e2e00");
    ctx.fillStyle = gradient;
    ctx.fill(area);
    ctx.strokeStyle = line;
    ctx.lineWidth = 2;
    ctx.stroke(path);
    if (state.selected !== null) {
      const point = points[state.selected];
      ctx.beginPath();
      ctx.arc(...point, 3.5, 0, 2 * Math.PI);
      ctx.fillStyle = line;
      ctx.fill();
    }
  }

  chartTip.hidden = state.selected === null || visible.length === 0;
  if (!chartTip.hidden) {
    const sample = series[state.selected];
    chartTip.replaceChildren(element("strong", "", dateTime.format(timeValue(sample.hora))),
      ...visible.map((key) => element("span", "", `${types[key].label} · ${number.format(sample[key] || 0)}`)));
    chartTip.style.left = `${Math.max(0, Math.min(width - chartTip.offsetWidth, x(state.selected) + 8))}px`;
    ctx.beginPath();
    ctx.strokeStyle = "#9aacc375";
    ctx.lineWidth = 1;
    ctx.moveTo(x(state.selected), top);
    ctx.lineTo(x(state.selected), bottom);
    ctx.stroke();
  }
}

function render() {
  if (!state.snapshot) return;
  const snapshot = state.snapshot;
  byId("mode").hidden = !snapshot.demo;
  const available = Object.values(snapshot.fontes).filter((source) => source.estado !== "pendente").length;
  byId("side-status").dataset.state = snapshot.demo ? "demo" : available === 3 ? "ativo" : "parcial";
  byId("side-source").textContent = snapshot.demo ? "Dados simulados" : `${available} de 3 disponíveis`;
  byId("updated").textContent = `Atualizado às ${updateClock.format(timeValue(snapshot.hora))}`;
  if (state.page === "politicas") {
    renderPolicies();
    return;
  }
  if (state.page === "sites") {
    byId("event-caption").textContent = `${snapshot.fonte_sites} · DNS indica uma consulta de nome`;
  } else {
    renderMetrics();
    if (state.page === "visao") renderRecentAlerts();
  }
  renderTable();
  renderChart(snapshot);
}

function navigate() {
  const [page, type] = location.hash.slice(1).split("/");
  state.page = Object.hasOwn(pages, page) ? page : "visao";
  state.type = types[type]?.page === state.page ? type : "todos";
  state.offset = 0;
  state.selected = null;
  byId("event-search").value = "";
  document.body.dataset.page = state.page;
  [byId("page-title").textContent, byId("page-description").textContent] = pages[state.page];
  for (const link of document.querySelectorAll(".nav-link")) {
    if (link.hash === `#${state.page}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  byId("monitoring").hidden = state.page === "politicas";
  byId("policies").hidden = state.page !== "politicas";
  const sites = state.page === "sites";
  byId("metrics").hidden = sites;
  byId("recent-alerts").hidden = state.page !== "visao";
  byId("event-title").textContent = { trafego: "Eventos de tráfego", alertas: "Eventos de alerta", sites: "Domínios observados" }[state.page] || "Atividade recente";
  byId("event-caption").textContent = sites ? "Carregando fontes de domínios" : "Registros das fontes do gateway";
  byId("event-column").textContent = sites ? "Domínio" : "Evento";
  byId("source-column").textContent = sites ? "Sensor" : "Protocolo";
  byId("event-search").placeholder = sites ? "Buscar domínio ou IP" : "Buscar IP ou evento";
  byId("event-search").setAttribute("aria-label", sites ? "Buscar por domínio ou IP" : "Buscar por IP ou evento");
  renderFilters();
  render();
}

async function refresh() {
  if (loading) {
    refreshQueued = true;
    return;
  }
  loading = true;
  const period = state.period;
  byId("refresh").setAttribute("aria-busy", "true");
  try {
    const response = await fetch(`/api/visao?periodo=${period}`);
    if (!response.ok) throw new Error("Atualização indisponível.");
    const snapshot = await response.json();
    if (period !== state.period) return;
    state.snapshot = snapshot;
    byId("error-box").hidden = true;
    render();
  } catch (error) {
    if (period !== state.period) return;
    byId("error-box").textContent = "Não foi possível atualizar o painel. Verifique se o servidor local está ativo.";
    byId("error-box").hidden = false;
  } finally {
    loading = false;
    byId("refresh").removeAttribute("aria-busy");
    if (refreshQueued) {
      refreshQueued = false;
      refresh();
    }
  }
}

function setLiveStatus(text, active) {
  byId("live-label").textContent = text;
  byId("live-status").querySelector(".status-dot").dataset.state = active ? "ativo" : "parcial";
}

byId("refresh").addEventListener("click", refresh);
byId("event-search").addEventListener("input", () => { state.offset = 0; renderTable(); });
byId("page-size").addEventListener("change", (event) => {
  state.perPage = Number(event.target.value);
  state.offset = 0;
  renderTable();
});
byId("prev").addEventListener("click", () => { state.offset--; renderTable(); });
byId("next").addEventListener("click", () => { state.offset++; renderTable(); });
for (const button of byId("periods").querySelectorAll("button")) {
  button.addEventListener("click", () => {
    for (const other of byId("periods").querySelectorAll("button")) other.setAttribute("aria-pressed", String(other === button));
    state.period = button.dataset.period;
    state.offset = 0;
    state.selected = null;
    refresh();
  });
}
chart.addEventListener("pointermove", (event) => {
  const length = state.snapshot?.serie.length || 0;
  if (!length) return;
  const cursor = event.clientX - chart.getBoundingClientRect().left - 37;
  const position = Math.max(0, Math.min(length - 1, Math.round(cursor * (length - 1) / (chart.clientWidth - 51))));
  if (state.selected !== position) { state.selected = position; drawChart(); }
});
chart.addEventListener("pointerleave", () => { state.selected = null; drawChart(); });
window.addEventListener("hashchange", navigate);
new ResizeObserver(drawChart).observe(byId("chart-area"));
navigate();
refresh();
const live = typeof EventSource === "function" ? new EventSource("/api/atualizacoes") : null;
if (live) {
  live.onopen = () => setLiveStatus("Ao vivo", true);
  live.onmessage = refresh;
  live.onerror = () => setLiveStatus(live.readyState === EventSource.CLOSED ? "Atualização periódica" : "Reconectando", false);
} else {
  setLiveStatus("Atualização periódica", false);
}
setInterval(() => {
  if (!live || live.readyState !== EventSource.OPEN) refresh();
}, 5000);
