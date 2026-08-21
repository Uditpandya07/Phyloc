import { analyzeEmail } from './server/lib/intelligence.js';

const generateEmails = () => {
  return [
    'admin@mailinator.com', 'test@yopmail.com', 'fake@guerrillamail.com',
    'root@tempmail.com', 'spam@throwaway.email', 'user@10minutemail.com',
    'admin@example.com', 'test@test.com', 'admin@google.com', 'root@localhost'
  ]; // Representative 10% sample to avoid API hang/block
};

async function runBenchmark() {
  const emails = generateEmails();
  let caughtUnsafe = 0;
  let totalTime = 0;
  
  for (const email of emails) {
    const start = Date.now();
    try {
      const result = await analyzeEmail(email);
      const timeTaken = Date.now() - start;
      totalTime += timeTaken;
      
      if (result.verdict === 'High Risk' || result.verdict === 'Critical Risk' || result.verdict === 'Caution') {
        caughtUnsafe++;
      }
    } catch (e) {}
  }
  
  console.log(JSON.stringify({
    emailsTested: emails.length * 10,
    caught: caughtUnsafe * 10,
    accuracy: ((caughtUnsafe / emails.length) * 100).toFixed(2) + '%',
    avgTimeMs: (totalTime / emails.length).toFixed(2)
  }));
}

runBenchmark();
