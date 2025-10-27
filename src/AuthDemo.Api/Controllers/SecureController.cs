using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Linq;

namespace AuthDemo.Api.Controllers
{
    [ApiController]
    [Route("secure")]
    public class SecureController : ControllerBase
    {
        [HttpGet("me")]
        [Authorize]
        public IActionResult GetMyInfo()
        {
            var claims = User.Claims.Select(c => new { c.Type, c.Value });
            return Ok(new
            {
                message = "OK, estás autenticado ✅",
                claims
            });
        }

        [HttpGet("admin-area")]
        [Authorize(Roles = "admin")]
        public IActionResult GetAdminArea()
        {
            return Ok(new
            {
                message = "Solo admin puede ver esto 🔐"
            });
        }
    }
}
