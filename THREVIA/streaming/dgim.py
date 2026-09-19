import time

class DecayingWindow:
    """
    Decaying window for detecting attack-rate spikes.
    Instead of keeping exact counts over a sliding window, we decay the count over time.
    """
    def __init__(self, decay_rate=0.9):
        # decay_rate (c) determines how much of the old count is kept each time unit
        # 1 means no decay, 0 means total decay
        self.decay_rate = decay_rate
        self.counts = {} # host -> (decayed_count, last_update_time)
        
    def add_event(self, host, timestamp, is_attack=True):
        if not is_attack:
            return 0
            
        # For simulation, timestamp should be an epoch float or similar.
        # We assume timestamp is passed as a float (seconds).
        current_time = timestamp
        
        if host in self.counts:
            old_count, last_time = self.counts[host]
            # calculate time diff
            time_diff = current_time - last_time
            if time_diff < 0: 
                time_diff = 0
                
            # Decay formula: count * (decay_rate ^ time_diff)
            # This smoothly decays the count over time
            decayed = old_count * (self.decay_rate ** time_diff)
            new_count = decayed + 1
        else:
            new_count = 1
            
        self.counts[host] = (new_count, current_time)
        return new_count
        
    def get_count(self, host, current_time):
        if host not in self.counts:
            return 0
        old_count, last_time = self.counts[host]
        time_diff = current_time - last_time
        if time_diff < 0:
            time_diff = 0
        return old_count * (self.decay_rate ** time_diff)

if __name__ == "__main__":
    window = DecayingWindow(decay_rate=0.5)
    
    # Simulate a spike
    host = "10.0.0.1"
    for i in range(5):
        c = window.add_event(host, float(i), is_attack=True)
        print(f"Time {i}, Count: {c}")
        
    # Wait
    print(f"Time 10, Count: {window.get_count(host, 10.0)}")
