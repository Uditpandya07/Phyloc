import mark from "../assets/phishx-mark.png";

export const PHISHX_URL = "https://phishx-app.vercel.app/";

export default function ByPhishX() {
  return (
    <a className="by-phishx" href={PHISHX_URL} target="_blank" rel="noreferrer">
      <img src={mark} alt="" width="22" height="22" />
      <span>
        A <strong>Phish<b>X</b></strong> product
      </span>
    </a>
  );
}
