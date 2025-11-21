const fetch = global.fetch;
const { getConfig } = require('./config.js');

// Lightweight in-memory negative cache (ephemeral)
const cache = new Map();

function swedishBrandHeuristic(url){
  const host = url.hostname.toLowerCase();
  const brands = ['bankid','swedbank','nordea','klarna','handelsbanken','skatteverket'];
  for(const b of brands){
    if(host.includes(b)){
      // suspicious if brand combined with digits or extra tokens
      if(/\d/.test(host) || /(secure|login|verify|account|update)/.test(host.replace(b,''))){
        return { brand:b, suspicious:true };
      }
      return { brand:b, suspicious:false };
    }
  }
  return null;
}


async function urlhausLookup(target){
  const { urlhausEnabled } = getConfig();
  if(!urlhausEnabled) return { skipped:true };
  try {
    // URLhaus API expects POST with url parameter (https://urlhaus.abuse.ch/api/#submission-api)
    const resp = await fetch('https://urlhaus.abuse.ch/api/v1/urls/lookup/', {
      method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:`url=${encodeURIComponent(target)}`
    });
    if(!resp.ok) return { error:`URLhaus HTTP ${resp.status}` };
    const data = await resp.json();
    if(data.query_status === 'ok' && data.url_status && data.url_status !== 'online'){ // e.g. 'offline', but classification may exist
      return { flagged:true, raw:data };
    }
    if(data.query_status === 'ok' && data.url_status === 'online' && data.threat){
      return { flagged:true, raw:data };
    }
    return { flagged:false };
  } catch(e){ return { error:'URLhaus error' }; }
}

async function handle(urlStr) {
  if (cache.has(urlStr)) return cache.get(urlStr);
  let parsed;
  try { parsed = new URL(urlStr); } catch { return { status: 'invalid', details: 'Not a valid URL' }; }

  const brand = swedishBrandHeuristic(parsed) || undefined;
  const uh = await urlhausLookup(urlStr);

  let status = 'unknown';
  const detailLines = [];

  if (uh.error) {
    detailLines.push('URLhaus error');
  } else if (uh.flagged) {
    status = 'suspicious';
    detailLines.push('URLhaus threat intelligence indicator');
  }

  if (status === 'unknown') status = 'clean';

  if (brand) {
    if (brand.suspicious) {
      if (status === 'clean') status = 'suspicious';
      detailLines.push(`Potential deceptive brand usage: ${brand.brand}`);
    } else {
      detailLines.push(`Recognized brand domain: ${brand.brand}`);
    }
  }

  const result = {
    status,
    details: detailLines.join('; '),
    sources: {
      urlhaus: uh
    }
  };
  cache.set(urlStr, result);
  return result;
}

// Netlify style export
exports.handler = async (event) => {
  const urlStr = event.queryStringParameters.url;
  if(!urlStr) return { statusCode:400, body: JSON.stringify({ status:'missing', details:'url parameter required'}) };
  const data = await handle(urlStr);
  return { statusCode:200, headers:{'Content-Type':'application/json','Access-Control-Allow-Origin':'*'}, body: JSON.stringify(data) };
};

// Vercel style (uncomment if deploying on Vercel)
// module.exports = async (req, res) => {
//   const urlStr = req.query.url;
//   if(!urlStr){ res.status(400).json({ status:'missing', details:'url parameter required'}); return; }
//   const data = await handle(urlStr);
//   res.status(200).json(data);
// };
