import type { AxisScore } from "../engine/types";
import { CATEGORY_LABEL, LEVEL_LABEL, SEVERITY_LABEL, SeverityMark } from "./ui";

/**
 * A score drawn like a core sample. Each layer is a group of findings, coloured by the worst one in it and as thick as
 * its share of the score, in the same order as the list beside it.
 */
export function Core({ title, question, score }: { title: string; question: string; score: AxisScore }) {
  return (
    <section className="core" aria-label={`${title} score`}>
      <div className="core-column" aria-hidden="true">
        <div className="core-scale">
          {[0, 25, 50, 75, 100].map((n) => (
            <span key={n} style={{ bottom: `${n}%` }}>
              {n}
            </span>
          ))}
        </div>
        <div className="core-tube">
          <div className="core-fill" style={{ height: `${score.score}%` }}>
            {score.parts.map((p) => (
              <i key={p.category} className={`layer layer-${p.severity}`} style={{ flexGrow: p.share }} title={`${CATEGORY_LABEL[p.category]}: ${p.share} of ${score.score}, from ${p.points} points`} />
            ))}
          </div>
        </div>
      </div>
      <div className="core-text">
        <h2>{title}</h2>
        <p className="core-score">
          <strong>{score.score}</strong>
          <span>{LEVEL_LABEL[score.level]}</span>
        </p>
        <p className="core-question">{question}</p>
        {score.parts.length ? (
          <table>
            <caption className="hidden">What makes up the score</caption>
            <tbody>
              {score.parts.map((p) => (
                <tr key={p.category}>
                  <th scope="row">
                    <SeverityMark severity={p.severity} />
                    {CATEGORY_LABEL[p.category]}
                    <span className="hidden"> (worst finding: {SEVERITY_LABEL[p.severity]})</span>
                  </th>
                  <td className="number">{p.share}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="help">Nothing here added points.</p>
        )}
      </div>
    </section>
  );
}
