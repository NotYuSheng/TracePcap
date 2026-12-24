import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { beforeAll } from 'vitest';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { server } from '@/test/msw';
import { ArtifactSection, type ArtifactColumn } from '../ArtifactSection';
import type { ArtifactRow } from '../artifactsService';

// ScrollableTable observes its table with ResizeObserver, which jsdom doesn't define.
beforeAll(() => {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

const columns: ArtifactColumn<'websites'>[] = [
  { header: 'Name', cell: r => r.name },
  { header: 'Conversations', numeric: true, cell: r => String(r.conversations ?? 0) },
];

function page(rows: Partial<ArtifactRow<'websites'>>[], total: number, pageNo = 1, pageSize = 50) {
  return HttpResponse.json({
    data: rows,
    page: pageNo,
    pageSize,
    total,
    totalPages: Math.ceil(total / pageSize),
  });
}

const renderSection = () =>
  render(
    <ArtifactSection
      fileId="f1"
      section="websites"
      columns={columns}
      searchLabel="Search names"
      emptyText="No server names were seen in this capture."
      noun={['website', 'websites']}
    />
  );

describe('ArtifactSection (#1528)', () => {
  it('lists rows through the columns, with the total', async () => {
    server.use(
      http.get('*/files/f1/artifacts/websites', () =>
        page([{ name: 'shop.example', conversations: 3 }], 1)
      )
    );
    renderSection();
    expect(await screen.findByText('shop.example')).toBeInTheDocument();
    expect(screen.getByText('1 website')).toBeInTheDocument();
  });

  it('shows the empty text when the capture has none', async () => {
    server.use(http.get('*/files/f1/artifacts/websites', () => page([], 0)));
    renderSection();
    expect(
      await screen.findByText('No server names were seen in this capture.')
    ).toBeInTheDocument();
  });

  it('searches (debounced) from page 1 and reports matches', async () => {
    const seen: { q: string | null; page: string | null }[] = [];
    server.use(
      http.get('*/files/f1/artifacts/websites', ({ request }) => {
        const url = new URL(request.url);
        const q = url.searchParams.get('q');
        seen.push({ q, page: url.searchParams.get('page') });
        return q === 'shop'
          ? page([{ name: 'shop.example', conversations: 3 }], 1)
          : page([{ name: 'a.example', conversations: 1 }, { name: 'b.example', conversations: 1 }], 2);
      })
    );
    renderSection();
    await screen.findByText('a.example');

    fireEvent.change(screen.getByLabelText('Search names'), { target: { value: 'shop' } });
    expect(await screen.findByText('1 website match')).toBeInTheDocument();
    expect(screen.getByText('shop.example')).toBeInTheDocument();
    // The search request carried q=shop and reset to page 1.
    const searched = seen.find(s => s.q === 'shop');
    expect(searched).toBeTruthy();
    expect(searched?.page).toBe('1');
  });

  it('pages when there is more than one page', async () => {
    server.use(
      http.get('*/files/f1/artifacts/websites', () =>
        page([{ name: 'shop.example', conversations: 3 }], 120)
      )
    );
    renderSection();
    await screen.findByText('shop.example');
    // The pager renders (120 rows over 50 a page = 3 pages).
    await waitFor(() => expect(screen.getByRole("navigation", { name: /page navigation/i })).toBeInTheDocument());
  });

  it('shows an error when the section cannot load', async () => {
    server.use(http.get('*/files/f1/artifacts/websites', () => HttpResponse.error()));
    renderSection();
    expect(
      await screen.findByText(/Could not load this section/)
    ).toBeInTheDocument();
  });
});
