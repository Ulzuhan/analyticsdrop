package web

import _ "embed"

// BeaconJS is the <1KB measurement script sites embed. It sends the page
// path and the referring page only, with credentials omitted and no
// cookies. The key travels in the body for sendBeacon (which cannot set
// headers) and additionally as a header on the fetch path.
//
//go:embed beacon.js
var BeaconJS string
