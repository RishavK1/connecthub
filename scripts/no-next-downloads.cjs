// Application-owned preload: prevent Next's runtime compiler download fallback.
// Package artifacts must be reviewed and installed through the frozen lockfile.
const Module = require('node:module');
const original = Module._load;
Module._load = function (request, parent, isMain) {
  if (typeof request === 'string' && /(?:^|\/)download-swc(?:\.js)?$/.test(request)) {
    throw new Error('Runtime compiler downloads are disabled. Review/install the exact locked native dependency first.');
  }
  return original.call(this, request, parent, isMain);
};
