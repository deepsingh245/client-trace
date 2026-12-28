import { createDemo, el } from './ui.js';

const KEY_STEPS = { ArrowRight: 1, ArrowLeft: -1 };

/** Shows one group of demos at a time. The open group is kept in the address. */
export function createTabs(tabList, groups) {
  const tabs = groups.map(({ id, title }, i) =>
    el(
      'button',
      {
        type: 'button',
        role: 'tab',
        id: `tab-${id}`,
        'aria-controls': id,
        onclick: () => select(i),
        onkeydown: (event) => {
          let next = i + (KEY_STEPS[event.key] || 0);
          if (event.key === 'Home') next = 0;
          if (event.key === 'End') next = groups.length - 1;
          if (next === i) return;
          event.preventDefault();
          select((next + groups.length) % groups.length);
          tabs[(next + groups.length) % groups.length].focus();
        },
      },
      title,
    ),
  );
  const panels = groups.map(({ id, text, demos }) =>
    el(
      'section',
      { class: 'group', id, role: 'tabpanel', 'aria-labelledby': `tab-${id}` },
      el('h2', {}, text),
      el('div', { class: 'tiles' }, demos.map(createDemo)),
    ),
  );

  function select(index, updateAddress = true) {
    tabs.forEach((tab, i) => {
      tab.setAttribute('aria-selected', String(i === index));
      tab.tabIndex = i === index ? 0 : -1;
      panels[i].hidden = i !== index;
    });
    if (updateAddress) history.replaceState(null, '', `#${groups[index].id}`);
    // On phones the tabs scroll sideways
    const { offsetLeft, offsetWidth } = tabs[index];
    tabList.scrollLeft = offsetLeft - (tabList.clientWidth - offsetWidth) / 2;
  }

  const findOpen = () => groups.findIndex(({ id }) => `#${id}` === window.location.hash);
  window.addEventListener('hashchange', () => findOpen() >= 0 && select(findOpen(), false));

  tabList.append(...tabs);
  tabList.after(...panels);
  select(Math.max(0, findOpen()), false);
}
