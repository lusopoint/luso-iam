// The docs page (/docs). All topics are in one page, this shows one at a time
// based on the #id in the address
;(() => {
  const root = document.documentElement
  const byId = id => document.getElementById(id)
  const all = (selector, from = document) => [
    ...from.querySelectorAll(selector),
  ]
  const make = (tag, props = {}, ...children) => {
    const node = Object.assign(document.createElement(tag), props)
    node.append(...children)
    return node
  }
  const clean = text => text.replace(/\s+/g, ' ').trim()

  root.classList.add('js')

  const home = byId('home')
  const pages = all('.page')
  const links = all('.toc a')
  const linkFor = id => links.find(a => a.hash === `#${id}`)
  const titleOf = page => clean(linkFor(page.id).textContent)

  // "On this page" list, only for longer topics
  pages.forEach(page => {
    const heads = all('h3[id]', page)
    if (heads.length < 3) return
    const items = heads.map(h =>
      make(
        'li',
        {},
        make('a', { href: `#${h.id}`, textContent: clean(h.textContent) }),
      ),
    )
    const box = make(
      'nav',
      { className: 'on-page' },
      make('p', { textContent: 'On this page' }),
      make('ul', {}, ...items),
    )
    box.setAttribute('aria-label', 'On this page')
    const lede = page.querySelector('.lede') || page.querySelector('h1')
    lede.after(box)
  })

  // Previous and next links
  const pager = byId('pager')
  const pagerLink = (page, rel, label) =>
    make(
      'a',
      { href: `#${page.id}`, rel },
      make('small', { textContent: label }),
      titleOf(page),
    )
  const showPager = page => {
    const i = pages.indexOf(page)
    pager.replaceChildren()
    pager.hidden = page === home
    if (page === home) return
    pager.append(pagerLink(pages[i - 1], 'prev', 'Previous'))
    if (pages[i + 1]) pager.append(pagerLink(pages[i + 1], 'next', 'Next'))
  }

  // old links to the API groups have no api- prefix
  const findTarget = () => {
    let id = location.hash.slice(1)
    try {
      id = decodeURIComponent(id)
    } catch {
      // invalid link: keep it as it is, the start page is shown
    }
    return byId(id) || byId(`api-${id}`) || home
  }

  const show = moveFocus => {
    const found = findTarget()
    const page = found.closest('.page') || home
    const target = found.closest('.page') ? found : home
    pages.forEach(p => {
      p.hidden = p !== page
    })
    links.forEach(a => {
      if (a.hash === `#${page.id}`) a.setAttribute('aria-current', 'page')
      else a.removeAttribute('aria-current')
    })
    linkFor(page.id).scrollIntoView({ block: 'nearest' })
    showPager(page)
    document.title =
      page === home
        ? 'LusoIAM Documentation'
        : `${titleOf(page)} - LusoIAM Documentation`
    if (target === page) window.scrollTo(0, 0)
    else target.scrollIntoView()
    if (moveFocus && target === page) {
      const h1 = page.querySelector('h1')
      h1.tabIndex = -1
      h1.focus({ preventScroll: true })
    }
  }

  // Menu on small screens
  const menuBtn = byId('menuBtn')
  const setMenu = open => {
    root.classList.toggle('nav-open', open)
    menuBtn.setAttribute('aria-expanded', String(open))
  }
  menuBtn.addEventListener('click', () =>
    setMenu(!root.classList.contains('nav-open')),
  )
  byId('scrim').addEventListener('click', () => setMenu(false))

  // Search: each topic, heading and table row is one entry, with the text
  // that follows it
  const buildIndex = () =>
    pages
      .filter(page => page !== home)
      .flatMap(page => {
        const title = titleOf(page)
        const words = linkFor(page.id).dataset.keywords || ''
        const entries = [
          { id: page.id, title, where: '', words, text: '', weight: 3 },
        ]
        const isEntry = el =>
          el.matches('h3[id], tr[id], dt[id]') ||
          (el.matches('h4') && el.closest('.steps'))
        const visit = el => {
          if (el.matches('.on-page, h1')) return
          if (isEntry(el)) {
            const row = el.matches('tr')
            const head = row ? el.querySelector('code') : el
            const body =
              row &&
              (el.querySelector('.route-desc') || el.querySelector('td + td'))
            entries.push({
              id: el.id || entries.findLast(e => e.id).id,
              title: clean(head.textContent),
              where: title,
              words: '',
              text: row ? clean(body.textContent) : '',
              weight: row ? 1 : 2,
            })
            return
          }
          if (el.matches('p, li, pre, td, dd') && !el.querySelector('h4')) {
            entries[entries.length - 1].text += ` ${clean(el.textContent)}`
            return
          }
          ;[...el.children].forEach(visit)
        }
        ;[...page.children].forEach(visit)
        return entries
      })

  let index = null
  const search = query => {
    index = index || buildIndex()
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean)
    const score = entry => {
      const title = entry.title.toLowerCase()
      const words = entry.words.toLowerCase()
      const text = `${entry.where} ${entry.text}`.toLowerCase()
      const parts = terms.map(term => {
        // show topics and headings before table rows
        if (title.includes(term)) return entry.weight > 1 ? 10 : 5
        if (words.includes(term)) return 8
        return text.includes(term) ? 1 : 0
      })
      if (parts.includes(0)) return 0
      return parts.reduce((a, b) => a + b, 0) * 10 + entry.weight
    }
    return index
      .map(entry => ({ entry, points: score(entry) }))
      .filter(r => r.points > 0)
      .sort((a, b) => b.points - a.points)
      .map(r => r.entry)
      .slice(0, 20)
  }

  // the text around the match, with the match highlighted
  const snippet = (text, term) => {
    const at = text.toLowerCase().indexOf(term)
    if (at < 0) return []
    const from = at > 30 ? text.indexOf(' ', at - 30) + 1 : 0
    const end = at + term.length
    // end at a space so words aren't cut
    const stop = text.indexOf(' ', end + 50)
    return [
      (from > 0 ? '…' : '') + text.slice(from, at),
      make('mark', { textContent: text.slice(at, end) }),
      stop < 0 ? text.slice(end) : `${text.slice(end, stop)}…`,
    ]
  }

  const input = byId('search')
  const results = byId('results')
  const list = byId('resultsList')
  const toc = byId('toc')

  const runSearch = () => {
    const query = input.value.trim()
    results.hidden = !query
    toc.hidden = !!query
    if (!query) return
    const term = query.toLowerCase().split(/\s+/)[0]
    const found = search(query)
    byId('resultsNote').textContent = found.length
      ? `${found.length === 20 ? 'Best 20' : found.length} result${found.length === 1 ? '' : 's'}`
      : 'Nothing found. Try another word, such as "password" or "backup".'
    list.replaceChildren(
      ...found.map(entry => {
        const link = make('a', { href: `#${entry.id}` }, entry.title)
        if (entry.where)
          link.append(make('small', { textContent: entry.where }))
        const extract = snippet(entry.text.trim(), term)
        if (extract.length) link.append(make('small', {}, ...extract))
        return make('li', {}, link)
      }),
    )
    results.scrollTop = 0
  }
  const clearSearch = () => {
    input.value = ''
    runSearch()
  }

  input.addEventListener('input', runSearch)
  input.addEventListener('keydown', e => {
    if (e.key !== 'Enter' && e.key !== 'ArrowDown') return
    const first = list.querySelector('a')
    if (results.hidden || !first) return
    e.preventDefault()
    if (e.key === 'Enter') first.click()
    else first.focus()
  })
  list.addEventListener('keydown', e => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    e.preventDefault()
    const items = all('a', list)
    const next = items.indexOf(document.activeElement)
    const step = e.key === 'ArrowDown' ? 1 : -1
    ;(items[next + step] || (step < 0 ? input : items[next])).focus()
  })
  byId('searchBtn').addEventListener('click', () => {
    setMenu(true)
    input.focus()
  })

  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (input.value) clearSearch()
      else setMenu(false)
      return
    }
    const typing = e.target.closest('input, textarea, select')
    if (e.key !== '/' || typing || e.ctrlKey || e.metaKey || e.altKey) return
    e.preventDefault()
    setMenu(true)
    input.focus()
  })

  // clicking a link closes the menu and the search
  document.addEventListener('click', e => {
    const link = e.target.closest('a[href^="#"]')
    if (!link) return
    setMenu(false)
    clearSearch()
    // "Skip to the content" stays on the same topic
    if (link.hash === '#content') {
      e.preventDefault()
      byId('content').focus()
      return
    }
    if (link.hash === location.hash) {
      e.preventDefault()
      show(true)
    }
  })

  // Copy buttons
  if (navigator.clipboard) {
    all('.code').forEach(fig => {
      const button = make('button', {
        type: 'button',
        className: 'copy',
        textContent: 'Copy',
      })
      button.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(
            fig.querySelector('pre').textContent,
          )
          button.textContent = 'Copied'
        } catch {
          button.textContent = 'Not copied'
        }
        setTimeout(() => {
          button.textContent = 'Copy'
        }, 1500)
      })
      fig.querySelector('figcaption').append(button)
    })
  }

  window.addEventListener('hashchange', () => show(true))
  show(false)
})()
