(function () {
  try {
    if (localStorage.getItem('vulncult-theme') === 'dark') {
      document.documentElement.classList.add('dark');
      document.documentElement.style.colorScheme = 'dark';
    }
  } catch (_) {}
})();
