import { useEffect, useState } from "react";
import { request } from "../lib/api";
import { useSession } from "../lib/session";
import { Button, Empty } from "../components/ui";
import { Page } from "../components/Shell";

const ACRONYMS = ["GDPR", "CCPA", "SLA", "API"];
const slug = (title) => title.toLowerCase().replace(/[^a-z]+/g, "-");

// "1. DATA COLLECTION: We store..." -> { heading: "Data collection", body: "We store..." }
function readPoint(point) {
  const match = point.match(/^\d+\.\s*([^:]+):\s*(.*)$/s);
  if (!match) return { heading: "", body: point };
  const words = match[1].toLowerCase().replace(/\b[a-z]+\b/g, (word) => (ACRONYMS.includes(word.toUpperCase()) ? word.toUpperCase() : word));
  return { heading: words.charAt(0).toUpperCase() + words.slice(1), body: match[2] };
}

export default function Legal() {
  const { user } = useSession();
  const [documents, setDocuments] = useState(null);
  const [error, setError] = useState("");
  const load = () => {
    setError("");
    request("/api/legal")
      .then((answer) => setDocuments(answer.documents))
      .catch((failure) => setError(failure.message));
  };
  useEffect(load, []);

  return (
    <Page title="Legal" intro="Terms, privacy, acceptable use and security" quickCheck={Boolean(user)}>
      {error && (
        <Empty title="The documents did not load" action={<Button onClick={load}>Try again</Button>}>
          {error}
        </Empty>
      )}
      {documents && (
        <div className="legal">
          <nav aria-label="Documents">
            {documents.map((document) => (
              <a key={document.title} href={`#${slug(document.title)}`}>
                {document.title}
              </a>
            ))}
          </nav>
          <div>
            {documents.map((document) => (
              <article key={document.title} id={slug(document.title)}>
                <h2>{document.title}</h2>
                <p className="quiet">{document.subtitle}</p>
                <ol>
                  {document.points.map((point) => {
                    const { heading, body } = readPoint(point);
                    return (
                      <li key={point}>
                        {heading && <h3>{heading}</h3>}
                        <p>{body}</p>
                      </li>
                    );
                  })}
                </ol>
              </article>
            ))}
          </div>
        </div>
      )}
    </Page>
  );
}
