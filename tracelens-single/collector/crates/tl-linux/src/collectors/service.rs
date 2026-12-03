use tl_core::{Collector, Ctx, Outcome, ShardWriter};
pub struct ServiceCollector;
impl Collector for ServiceCollector {
    fn id(&self) -> &'static str {
        "ln_service"
    }
    fn filter_time(&self) -> bool {
        false
    }
    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> anyhow::Result<Outcome> {
        crate::systemd::collect(ctx, out, ".service", "ln_service.unit")
    }
}
