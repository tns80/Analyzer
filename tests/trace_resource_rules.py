"""Approved N4 dual-cap oracle. Pure offline arithmetic, never fabricates runs."""
def trend(values):
    n=len(values);mean_x=(n-1)/2;mean_y=sum(values)/n
    xx=sum((i-mean_x)**2 for i in range(n))
    xy=sum((i-mean_x)*(v-mean_y) for i,v in enumerate(values))
    yy=sum((v-mean_y)**2 for v in values)
    slope=xy/xx if xx else 0
    r2=xy*xy/(xx*yy) if xx and yy else 0
    monotonic=values[-1]>values[0] and all(b>=a for a,b in zip(values,values[1:]))
    return {'slopePerCycle':slope,'rSquared':r2,'positiveMonotonicRise':monotonic,
            'strongPositiveTrend':slope>0 and r2>=.8,'pass':not(monotonic or slope>0 and r2>=.8)}

def evaluate(cycles,measurements):
    rows=cycles['cycles']
    if len(rows)!=21 or rows[0]['phase']!='warmup' or rows[0]['measuredIndex'] is not None:
        raise ValueError('exactly one warmup and twenty measured cycles required')
    if any(r['phase']!='measured' or r['measuredIndex']!=i for i,r in enumerate(rows[1:],1)):
        raise ValueError('measured cycle identity/order mismatch')
    cold=cycles['before'];warm=rows[0]['after'];counts=[r['after']['handles'] for r in rows];memory=[r['after']['privateBytes'] for r in rows]
    htrend,mtrend=trend(counts),trend(memory)
    checks={'all21SessionsPassed':all(r['exitCode']==0 for r in rows),
        'coldCap10':max(counts)-cold['handles']<=10,
        'postWarmupCap2':max(counts[1:])-warm['handles']<=2,
        'noHandleLinearGrowth':htrend['pass'],'noPrivateBytesLinearGrowth':mtrend['pass'],
        'coldPrivateGrowth16MiB':max(memory)-cold['privateBytes']<=16*1024**2,
        'postWarmupPrivateGrowth16MiB':max(memory[1:])-warm['privateBytes']<=16*1024**2,
        'hostTrace128MiB':measurements['hostTraceIncrementEstimate']<=128*1024**2,
        'agent96MiB':measurements['agentIncrementEstimate']<=96*1024**2,
        'worker384MiB':measurements['workerAbsolutePeakEstimate']<=384*1024**2}
    return {'status':'PASS' if all(checks.values()) else 'FAIL','checks':checks,
        'coldMaxHandleGrowth':max(counts)-cold['handles'],'postWarmupMaxHandleGrowth':max(counts[1:])-warm['handles'],
        'handleTrend':htrend,'privateBytesTrend':mtrend,'handleSeries':counts,'privateBytesSeries':memory}
