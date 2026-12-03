import { useEffect, useState } from "react";
import { api } from "../api";

/**
 * True in the update-test build, as the core reports it (`build_info`, the `update-test`
 * feature). False until the core answers, and when it cannot.
 */
export function useTestBuild(): boolean {
  const [testBuild, setTestBuild] = useState(false);
  useEffect(() => {
    let mounted = true;
    api
      .buildInfo()
      .then((info) => {
        if (mounted) setTestBuild(info?.testBuild === true);
      })
      .catch(() => {});
    return () => {
      mounted = false;
    };
  }, []);
  return testBuild;
}
