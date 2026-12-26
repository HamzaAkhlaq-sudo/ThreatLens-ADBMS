// Small hook: call an API function and track data / loading / error.
import { useCallback, useEffect, useState } from "react";
import { errorMessage } from "../services/api.js";

export default function useFetch(apiCall, deps = []) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiCall();
      setData(response.data);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => {
    load();
  }, [load]);

  // Get the newest data without showing the loading state (the page does not flicker)
  const refresh = useCallback(async () => {
    try {
      setData((await apiCall()).data);
    } catch (err) {
      setError(errorMessage(err));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, loading, error, reload: load, refresh, setData };
}
