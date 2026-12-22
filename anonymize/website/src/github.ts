const REPOSITORY = 'plenoai/pleno-dlp';

export const GITHUB_URL = `https://github.com/${REPOSITORY}`;

/** Stars of the repository that GITHUB_URL opens. */
export const fetchStarCount = (): Promise<number | undefined> =>
  fetch(`https://api.github.com/repos/${REPOSITORY}`)
    .then((res) => res.json())
    .then((data) => data.stargazers_count);
