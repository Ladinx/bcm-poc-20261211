/* H-01 P2 negative control: loaded from the same gistUrl mechanism but
   makes no Forge-bridge call and renders no identity. */
(function () {
  var out = document.getElementById('gist-container') || document.body;
  out.innerHTML = '<div id="p2-control">control.js loaded: no bridge call, no identity</div>';
})();
