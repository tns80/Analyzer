import copy,unittest
from trace_resource_rules import evaluate
class Rules(unittest.TestCase):
    def setUp(self):
        self.cycles={'before':{'handles':56,'privateBytes':1000000},'cycles':[
            {'phase':'warmup' if i==0 else 'measured','measuredIndex':None if i==0 else i,'exitCode':0,
             'after':{'handles':64,'privateBytes':1200000+(i%2)*4096}} for i in range(21)]}
        self.memory={'hostTraceIncrementEstimate':1000000,'agentIncrementEstimate':1000000,'workerAbsolutePeakEstimate':1000000}
    def test_flat_handles_bounded_memory_noise(self):self.assertEqual(evaluate(self.cycles,self.memory)['status'],'PASS')
    def test_old_twenty_cycles_rejected(self):
        self.cycles['cycles'].pop()
        with self.assertRaises(ValueError):evaluate(self.cycles,self.memory)
    def test_two_warmups_rejected(self):
        self.cycles['cycles'][1]['phase']='warmup'
        with self.assertRaises(ValueError):evaluate(self.cycles,self.memory)
    def test_cold_cap(self):
        for r in self.cycles['cycles']:r['after']['handles']=67
        self.assertFalse(evaluate(self.cycles,self.memory)['checks']['coldCap10'])
    def test_steady_cap(self):
        self.cycles['cycles'][10]['after']['handles']=67
        self.assertFalse(evaluate(self.cycles,self.memory)['checks']['postWarmupCap2'])
    def test_linear_memory_growth_below_absolute_cap(self):
        for i,r in enumerate(self.cycles['cycles']):r['after']['privateBytes']=1200000+i*4096
        result=evaluate(self.cycles,self.memory)
        self.assertTrue(result['checks']['postWarmupPrivateGrowth16MiB']);self.assertFalse(result['checks']['noPrivateBytesLinearGrowth'])
    def test_independent_memory_limits(self):
        for name,cap in [('hostTraceIncrementEstimate',128),('agentIncrementEstimate',96),('workerAbsolutePeakEstimate',384)]:
            values=copy.copy(self.memory);values[name]=cap*1024**2+1
            self.assertEqual(evaluate(self.cycles,values)['status'],'FAIL')
if __name__=='__main__':unittest.main()
