const number = new Intl.NumberFormat("en-US");
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const day = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric" });
const dayTime = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
const monthYear = new Intl.DateTimeFormat("en-US", { month: "short", year: "numeric", timeZone: "UTC" });

const valid = (value) => value && !Number.isNaN(new Date(value).getTime());

export const formatNumber = (value) => number.format(value || 0);
export const formatCompact = (value) => compact.format(value || 0);
export const formatDay = (value) => (valid(value) ? day.format(new Date(value)) : "Unknown");
export const formatDayTime = (value) => (valid(value) ? dayTime.format(new Date(value)) : "Unknown");
export const formatMonth = (value) => (valid(value) ? monthYear.format(new Date(value)) : "Unknown date");
export const formatSeconds = (ms) => `${(ms / 1000).toFixed(1)} s`;
export const plural = (count, one, many = `${one}s`) => `${formatNumber(count)} ${count === 1 ? one : many}`;

export function localDateStamp(date = new Date()) {
  const pad = (part) => String(part).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

export function saveFile(content, filename, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

// "Mozilla/5.0 (Windows NT 10.0...) Chrome/140..." -> "Chrome on Windows"
export function describeDevice(userAgent = "") {
  const browser =
    [["Edg/", "Edge"], ["OPR/", "Opera"], ["Firefox/", "Firefox"], ["Chrome/", "Chrome"], ["Safari/", "Safari"], ["curl/", "curl"], ["node", "Node.js"]]
      .find(([token]) => userAgent.includes(token))?.[1] || "Unknown browser";
  const system =
    [["Android", "Android"], ["iPhone", "iPhone"], ["iPad", "iPad"], ["Windows", "Windows"], ["Mac OS", "macOS"], ["Linux", "Linux"]]
      .find(([token]) => userAgent.includes(token))?.[1];
  return system ? `${browser} on ${system}` : browser;
}

// 3 days, 7 months, 12 years.
export function formatAge(days) {
  if (days < 60) return plural(days, "day");
  if (days < 730) return plural(Math.floor(days / 30.4), "month");
  return plural(Math.floor(days / 365.25), "year");
}
