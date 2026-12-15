'use strict';
// Fills GitHub links from the Pages address (owner.github.io/<repo>/).
const owner = location.hostname.match(/^([a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)\.github\.io$/i)?.[1];
const folder = location.pathname.split('/')[1];
const repo = folder && !/\.html$/i.test(folder) ? folder : owner + '.github.io';
const target = document.documentElement.dataset.repository.trim() || (owner ? owner + '/' + repo : '');
if (/^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?\/[a-z0-9_.-]{1,100}$/i.test(target) && !target.endsWith('/.') && !target.endsWith('/..')) {
  for (const link of document.querySelectorAll('[data-github-path]')) {
    link.href = 'https://github.com/' + target + link.dataset.githubPath;
    link.hidden = false;
  }
}
