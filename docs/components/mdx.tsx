import defaultMdxComponents from 'fumadocs-ui/mdx';
import type { MDXComponents } from 'mdx/types';
import { Term } from './term';
import { Callout } from './callout';
import { GLOSSARY, isExternal } from '@/lib/glossary';
import { keepVersion } from '@/lib/versions';

const base = process.env.NEXT_BASE_PATH ?? '';

/** /glossary page body, generated from lib/glossary.ts; on a snapshot its links stay in `version`. */
export function Glossary({ version }: { version?: string }) {
  const entries = Object.entries(GLOSSARY).sort(([, a], [, b]) => a.term.localeCompare(b.term));
  return (
    <dl>
      {entries.map(([id, e]) => (
        <div key={id} id={id} className="scroll-mt-24">
          <dt className="font-semibold">{e.term}</dt>
          <dd className="ms-0 mb-4">
            {e.definition}{' '}
            {isExternal(e.href) ? (
              <a href={e.href} target="_blank" rel="noopener noreferrer">
                Learn more about {e.term}
                <span className="sr-only"> (opens in new tab)</span>
              </a>
            ) : (
              <a href={`${base}${version ? keepVersion(e.href, `/v${version}/`) : e.href}`}>Learn more about {e.term}</a>
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function getMDXComponents(components?: MDXComponents) {
  return {
    ...defaultMdxComponents,
    Callout,
    Term,
    Glossary,
    ...components,
  } satisfies MDXComponents;
}

export const useMDXComponents = getMDXComponents;

declare global {
  type MDXProvidedComponents = ReturnType<typeof getMDXComponents>;
}
