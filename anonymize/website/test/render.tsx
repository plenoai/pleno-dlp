import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import Markdown from '../src/components/Markdown';
import DocsPage from '../src/pages/DocsPage';

export { parseSpec } from '../src/openapi';

export const renderDocs = () =>
  renderToStaticMarkup(
    <MemoryRouter>
      <DocsPage />
    </MemoryRouter>,
  );

export const renderMarkdown = (source: string) =>
  renderToStaticMarkup(<Markdown source={source} headingLevel={2} />);
