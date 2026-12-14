namespace BrowserGuard.Network.WebRtc;

/// <summary>
/// Page served to the hidden Chromium. The script gathers ICE candidates with the same
/// WebRTC policy as the real profile and posts them back to the harness.
/// </summary>
internal static class WebRtcHarnessPage
{
    public const string Html = """
<!doctype html>
<html>
<head><meta charset="utf-8"><title>Browser Guard ICE check</title></head>
<body>
<script>
(function () {
  var candidates = [];
  var sent = false;
  function send(status) {
    if (sent) { return; }
    sent = true;
    var body = JSON.stringify({ candidates: candidates, status: status });
    try {
      fetch('report', { method: 'POST', body: body, headers: { 'Content-Type': 'application/json' } });
    } catch (e) { }
  }
  try {
    var pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    pc.onicecandidate = function (e) {
      if (e.candidate && e.candidate.candidate) {
        candidates.push(e.candidate.candidate);
      }
    };
    pc.onicegatheringstatechange = function () {
      if (pc.iceGatheringState === 'complete') { send('complete'); }
    };
    pc.createDataChannel('probe');
    pc.createOffer()
      .then(function (offer) { return pc.setLocalDescription(offer); })
      .catch(function () { send('error'); });
    setTimeout(function () { send('timeout'); }, 7000);
  } catch (e) {
    send('error');
  }
})();
</script>
</body>
</html>
""";
}
