export default function Page() {
  const mobile = /^1[3-9]\d{9}$/;
  const idCard = /^\d{17}[\dXx]$/;
  return <main>
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Example" />
    <script src="https://cdn.jsdelivr.net/npm/demo"></script>
    <script src="https://www.google.com/recaptcha/api.js"></script>
    <footer>京ICP备12345678号 | 沪ICP备26100001号-2</footer>
  </main>;
}
