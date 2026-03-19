// Netlify serverless function to resolve short URLs
// Does a HEAD request (no-follow) to get redirect Location header
// Also checks the preview page for blocked/flagged status

const https = require('https');
const http = require('http');

function headRequest(url, maxRedirects) {
  if (maxRedirects === undefined) maxRedirects = 0;
  return new Promise(function(resolve, reject) {
    var mod = url.startsWith('https') ? https : http;
    var options = {
      method: 'HEAD',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; LinkChecker/1.0)'
      }
    };
    var req = mod.request(url, options, function(res) {
      var location = res.headers['location'] || null;
      // Follow redirects if requested and location exists
      if (maxRedirects > 0 && location && res.statusCode >= 300 && res.statusCode < 400) {
        // Make location absolute if relative
        if (location.startsWith('/')) {
          var parsed = new URL(url);
          location = parsed.protocol + '//' + parsed.host + location;
        }
        headRequest(location, maxRedirects - 1).then(resolve).catch(reject);
        return;
      }
      resolve({
        statusCode: res.statusCode,
        location: location,
        headers: res.headers
      });
    });
    req.on('error', function(err) {
      reject(err);
    });
    req.setTimeout(8000, function() {
      req.destroy();
      reject(new Error('Request timeout'));
    });
    req.end();
  });
}

function fetchPage(url) {
  return new Promise(function(resolve, reject) {
    var mod = url.startsWith('https') ? https : http;
    var options = {
      method: 'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; LinkChecker/1.0)'
      }
    };
    var req = mod.request(url, options, function(res) {
      var body = '';
      res.on('data', function(chunk) {
        body += chunk;
        // Limit to 50KB to avoid huge pages
        if (body.length > 50000) {
          req.destroy();
          resolve(body);
        }
      });
      res.on('end', function() {
        resolve(body);
      });
    });
    req.on('error', function(err) {
      reject(err);
    });
    req.setTimeout(8000, function() {
      req.destroy();
      reject(new Error('Request timeout'));
    });
    req.end();
  });
}

function detectBlockedPage(html) {
  // Bitly-specific blocked/flagged detection
  var bitlyMatch = html.match(/has been (blocked|flagged) by Bitly/i);
  if (bitlyMatch) {
    var verb = bitlyMatch[1].toLowerCase();
    return { blocked: true, reason: 'This link has been ' + verb + " by Bitly's Trust & Safety systems as potentially harmful." };
  }
  if (/flagged as redirecting to malicious or spam/i.test(html)) {
    return { blocked: true, reason: 'This link has been flagged as redirecting to malicious or spam content.' };
  }
  // Check for "blocked by Bitly's systems"
  if (/blocked by Bitly/i.test(html)) {
    return { blocked: true, reason: "This link has been blocked by Bitly's systems as potentially harmful." };
  }
  // Generic blocked page detection
  var hasAction = /(blocked|flagged|suspended|disabled|removed|deactivated|restricted)/i.test(html);
  var hasThreat = /(malicious|harmful|spam|phishing|unsafe|dangerous|suspicious|malware|deceptive|abusive)/i.test(html);
  var hasContext = /(warning|caution|safety|security|trust|protect|risk)/i.test(html);
  if (hasAction && hasThreat && hasContext) {
    return { blocked: true, reason: 'This link appears to have been flagged as unsafe by the URL shortener service.' };
  }
  return { blocked: false, reason: null };
}

exports.handler = async function(event) {
  // CORS headers
  var headers = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Content-Type': 'application/json'
  };

  // Handle preflight
  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 204, headers: headers, body: '' };
  }

  var url = event.queryStringParameters && event.queryStringParameters.url;
  if (!url) {
    return {
      statusCode: 400,
      headers: headers,
      body: JSON.stringify({ error: 'Missing url parameter' })
    };
  }

  // Validate URL
  try {
    new URL(url);
  } catch (e) {
    return {
      statusCode: 400,
      headers: headers,
      body: JSON.stringify({ error: 'Invalid URL' })
    };
  }

  try {
    // Step 1: HEAD request to get redirect location (no follow)
    var headResult = await headRequest(url, 0);
    var destination = headResult.location || null;
    var redirectStatus = headResult.statusCode;

    // Step 2: Check if the link is blocked/flagged
    // For Bitly links, check the preview page (url + suffix)
    var blocked = false;
    var blockReason = null;
    var previewUrl = null;

    var isBitly = /bit\.ly|bitly\.com|j\.mp/i.test(url);
    var isTinyurl = /tinyurl\.com/i.test(url);
    var isIsgd = /is\.gd|v\.gd/i.test(url);

    // Build preview URL
    if (isBitly) {
      previewUrl = url.replace(/\/$/, '') + '+';
    } else if (isTinyurl) {
      var tinyPath = url.replace(/^https?:\/\/tinyurl\.com/i, '');
      previewUrl = 'https://preview.tinyurl.com' + tinyPath;
    } else if (isIsgd) {
      previewUrl = url.replace(/\/$/, '') + '-';
    }

    // Try to fetch the preview page to detect blocked status
    if (previewUrl) {
      try {
        var previewHtml = await fetchPage(previewUrl);
        var blockInfo = detectBlockedPage(previewHtml);
        blocked = blockInfo.blocked;
        blockReason = blockInfo.reason;
      } catch (e) {
        // Preview fetch failed - not critical, continue
      }
    }

    // If no preview URL available, or for non-shortener URLs,
    // try fetching the short URL itself to check for warning pages
    if (!blocked && !previewUrl) {
      try {
        var pageHtml = await fetchPage(url);
        var blockInfo2 = detectBlockedPage(pageHtml);
        blocked = blockInfo2.blocked;
        blockReason = blockInfo2.reason;
      } catch (e) {
        // Fetch failed - not critical
      }
    }

    // Step 3: If HEAD didn't give us a redirect, try GET with redirect follow
    if (!destination && redirectStatus !== 301 && redirectStatus !== 302 && redirectStatus !== 307 && redirectStatus !== 308) {
      try {
        var followResult = await headRequest(url, 5);
        // If we ended up somewhere different, that's our destination
        if (followResult.statusCode === 200 || followResult.statusCode === 403) {
          // We can't easily get final URL from Node HTTP, so skip
        }
      } catch (e) {
        // Follow failed
      }
    }

    return {
      statusCode: 200,
      headers: headers,
      body: JSON.stringify({
        resolved: !!destination,
        destination: destination,
        redirectStatus: redirectStatus,
        blocked: blocked,
        blockReason: blockReason,
        previewUrl: previewUrl
      })
    };
  } catch (e) {
    return {
      statusCode: 500,
      headers: headers,
      body: JSON.stringify({ error: 'Resolution failed: ' + e.message })
    };
  }
};
