package web

import _ "embed"

// BeaconJS is the <1KB measurement script sites embed. It sends the page
// path and the referring page only, using fetch first (credentials omitted,
// keepalive enabled, X-Write-Key header) and falling back to sendBeacon with
// text/plain when fetch is unavailable or fails. Setting data-spa="true"
// enables automatic tracking on history.pushState and popstate transitions.
//
//go:embed beacon.js
var BeaconJS string
